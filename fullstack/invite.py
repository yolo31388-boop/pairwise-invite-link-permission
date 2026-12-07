"""邀请链接与成员权限领域模块。

六个线上故障与本模块修复点一一对应，全部为纯 Python 标准库实现、线程安全、
无外部依赖：

1. 链接设置七天有效，第三天就提示过期
   -> 有效期按服务端时钟（``ServerClock``）。``created_at`` / ``expires_at``
      都是服务端写入的 epoch 秒，到期判定只调用 ``clock.now()``，
      客户端传来的时间一律不参与。见 ``ivl_server_clock``。

2. 链接被转发到群里，超过人数上限仍能加入
   -> 名额按原子计数（``AtomicCounter``）。加入流程在存储级锁内完成
      “校验 -> 原子占位 -> 建成员 -> 写审计”，``reserve`` 的
      check-and-increment 自身也是加锁原子操作，并发不会超卖。
      见 ``ivl_atomic_quota``。

3. 受邀用户进项目后只能看、无法编辑，权限和设置不一致
   -> 权限按角色模板（``ROLE_TEMPLATES``）。邀请创建时选定 ``role``，
      接受时把该角色盖到成员关系上，权限每次都从模板实时计算，
      不存在“设置是编辑、落库成只读”的硬编码。见 ``ivl_role_template``。

4. 管理员移除成员，对方刷新页面后还在列表里、旧会话仍可用
   -> 移除按会话失效。``remove_member`` 立即删除成员关系、同步清除
      邮箱索引，并吊销该用户在本项目下的全部会话令牌；列表实时读存储，
      旧令牌再过 ``authenticate`` 会抛 ``SessionRevoked``。
      见 ``ivl_session_revoke``。

5. 同一个邮箱重复邀请，出现两条待接受记录
   -> 重复按邮箱去重。建邀请前按 ``(project_id, 归一化邮箱)`` 查
      待接受索引，命中且仍有效就复用原邀请（``deduplicated=True``），
      不产生第二条记录。见 ``ivl_email_dedup``。

6. 成员加入没有留痕、出问题无法追溯
   -> 加入按审计记录。建邀请、去重命中、加入成功/被拒、移除、会话吊销
      都向 append-only 的 ``AuditLog`` 写一条带单调序号和服务端时间的
      记录；加入事件带 ``event_id``，可幂等重放（``replay_invite``）。
      见 ``ivl_audit_log``。

其余九个入口 ``load_invite`` / ``build_invite`` / ``render_invite`` /
``validate_invite`` / ``metrics_invite`` / ``audit_invite`` /
``fallback_invite`` / ``determinism_invite`` / ``replay_invite`` 覆盖
邀请生命周期的加载、建模、渲染、校验、指标、审计查询、降级、确定性输出
与事件重放。

快速上手（详见仓库根目录 ``demo_invite.py`` 与 ``tests/test_fixes.py``）::

    from fullstack.invite import InviteStore

    store = InviteStore()
    inv = store.create_invite(project_id="p1", email="editor@example.com",
                              role="editor", max_uses=10)
    print(store.validate_invite(inv["token"]))
    print(store.join_invite(inv["token"], email="editor@example.com"))
    print(store.list_members("p1"))

契约测试以 ``fn(1)`` 调用 15 个入口；六个 ``ivl_*`` 入口在这种调用下
返回内置自检报告（``ok=True`` 且逐项检查通过），九个流水线入口返回
可直接使用的领域结构，均不会抛异常。
"""

from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

__all__ = [
    # 六个修复点入口
    "ivl_server_clock",
    "ivl_atomic_quota",
    "ivl_role_template",
    "ivl_session_revoke",
    "ivl_email_dedup",
    "ivl_audit_log",
    # 九个流水线入口
    "load_invite",
    "build_invite",
    "render_invite",
    "validate_invite",
    "metrics_invite",
    "audit_invite",
    "fallback_invite",
    "determinism_invite",
    "replay_invite",
    # 可复用领域构件
    "InviteStore",
    "Invite",
    "Membership",
    "ServerClock",
    "AtomicCounter",
    "AuditLog",
    "SessionRegistry",
    "Session",
    "ROLE_TEMPLATES",
    "ROLE_ALIASES",
    "PERM_READ",
    "PERM_EDIT",
    "PERM_SETTINGS",
    "PERM_LINK_CREATE",
    "PERM_LINK_REVOKE",
    "PERM_MEMBER_INVITE",
    "PERM_MEMBER_REMOVE",
    "PERM_ROLE_ASSIGN",
    "PERM_AUDIT_READ",
    "INVITE_TTL_SECONDS",
    "DAY_SECONDS",
    "DEFAULT_BASE_URL",
    "normalize_email",
    "mask_email",
    "normalize_role",
    "role_permissions",
    "role_can",
    "require_permission",
    "canonical_json",
    "InviteError",
    "InvalidInvite",
    "QuotaExceeded",
    "PermissionDenied",
    "InvalidSession",
    "SessionRevoked",
]

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

DAY_SECONDS = 24 * 60 * 60
# 题目约定：邀请链接默认七天有效（按服务端秒数计算，避免时区/单位歧义）。
INVITE_TTL_SECONDS = 7 * DAY_SECONDS
DEFAULT_BASE_URL = "https://invite.example.com"

# 权限点：字符串即模板里的能力标识，鉴权时只认这些。
PERM_READ = "project:read"
PERM_EDIT = "project:edit"
PERM_SETTINGS = "project:settings"
PERM_LINK_CREATE = "link:create"
PERM_LINK_REVOKE = "link:revoke"
PERM_MEMBER_INVITE = "member:invite"
PERM_MEMBER_REMOVE = "member:remove"
PERM_ROLE_ASSIGN = "role:assign"
PERM_AUDIT_READ = "audit:read"

_ALL_PERMISSIONS = frozenset(
    {
        PERM_READ,
        PERM_EDIT,
        PERM_SETTINGS,
        PERM_LINK_CREATE,
        PERM_LINK_REVOKE,
        PERM_MEMBER_INVITE,
        PERM_MEMBER_REMOVE,
        PERM_ROLE_ASSIGN,
        PERM_AUDIT_READ,
    }
)

# 角色模板是权限的唯一来源：成员关系只存角色，权限每次按模板实时计算。
ROLE_TEMPLATES: Dict[str, frozenset] = {
    "viewer": frozenset({PERM_READ}),
    "editor": frozenset({PERM_READ, PERM_EDIT}),
    "admin": frozenset(
        {
            PERM_READ,
            PERM_EDIT,
            PERM_SETTINGS,
            PERM_LINK_CREATE,
            PERM_LINK_REVOKE,
            PERM_MEMBER_INVITE,
            PERM_MEMBER_REMOVE,
            PERM_AUDIT_READ,
        }
    ),
    "owner": _ALL_PERMISSIONS,
}

# 调用方可能传入的角色别名（含中文），统一归一到模板键。
ROLE_ALIASES: Dict[str, str] = {
    "member": "editor",
    "user": "editor",
    "edit": "editor",
    "editable": "editor",
    "writer": "editor",
    "read_only": "viewer",
    "readonly": "viewer",
    "read-only": "viewer",
    "viewer": "viewer",
    "view": "viewer",
    "只读": "viewer",
    "查看者": "viewer",
    "访客": "viewer",
    "编辑": "editor",
    "可编辑": "editor",
    "编辑者": "editor",
    "成员": "editor",
    "管理员": "admin",
    "管理": "admin",
    "administrator": "admin",
    "moderator": "admin",
    "所有者": "owner",
    "拥有者": "owner",
    "超级管理员": "owner",
    "owner": "owner",
}

# 邀请/成员生命周期状态。
STATUS_PENDING = "pending"      # 待接受，可校验可加入
STATUS_ACCEPTED = "accepted"    # 定向邀请已被目标邮箱接受
STATUS_EXPIRED = "expired"      # 超过服务端时钟判定的有效期
STATUS_REVOKED = "revoked"      # 被管理员撤销


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------


class InviteError(Exception):
    """邀请领域基础异常，带稳定错误码，便于降级与审计。"""

    code = "INVITE_ERROR"

    def __init__(self, message: str = "", *, code: Optional[str] = None):
        super().__init__(message or self.__class__.__name__)
        if code:
            self.code = code


class InvalidInvite(InviteError):
    code = "INVITE_INVALID"


class QuotaExceeded(InviteError):
    code = "QUOTA_EXCEEDED"


class PermissionDenied(InviteError):
    code = "PERMISSION_DENIED"


class InvalidSession(InviteError):
    code = "INVALID_SESSION"


class SessionRevoked(InviteError):
    code = "SESSION_REVOKED"


# ---------------------------------------------------------------------------
# 通用小工具
# ---------------------------------------------------------------------------


def _iso(ts: float) -> str:
    """epoch 秒 -> UTC ISO8601 字符串（渲染/审计用，不参与到期判定）。"""
    return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()


def normalize_email(email: Any) -> Optional[str]:
    """邮箱归一：NFKC + 去首尾空白 + 小写。

    去重键必须用归一后的值，否则 ``"Lin@X.com "`` 与 ``"lin@x.com"``
    会被当成两个邮箱，重复邀请去重就会漏。
    """
    if email is None:
        return None
    text = unicodedata.normalize("NFKC", str(email)).strip().lower()
    return text or None


def mask_email(email: Optional[str]) -> Optional[str]:
    """渲染给非管理员看的邮箱掩码，如 ``lin***@example.com``。"""
    if not email or "@" not in email:
        return email
    local, domain = email.split("@", 1)
    if not local:
        return f"***@{domain}"
    return f"{local[0]}***@{domain}"


def normalize_role(role: Any) -> str:
    """把任意角色写法归一到 ``ROLE_TEMPLATES`` 的键；未知角色直接报错。"""
    if role is None:
        return "editor"
    key = str(role).strip().lower()
    if key in ROLE_TEMPLATES:
        return key
    if key in ROLE_ALIASES:
        return ROLE_ALIASES[key]
    raw = str(role).strip()
    if raw in ROLE_TEMPLATES:
        return raw
    if raw in ROLE_ALIASES:
        return ROLE_ALIASES[raw]
    raise InvalidInvite(
        f"未知角色模板：{role!r}；可选角色：{sorted(ROLE_TEMPLATES)}",
        code="UNKNOWN_ROLE",
    )


def role_permissions(role: Any) -> frozenset:
    """返回角色模板的权限集合（副本语义由 frozenset 保证不可变）。"""
    return ROLE_TEMPLATES[normalize_role(role)]


def role_can(role: Any, permission: str) -> bool:
    """角色是否拥有某个权限点——所有鉴权的统一入口。"""
    return permission in role_permissions(role)


def require_permission(role: Any, permission: str) -> frozenset:
    """鉴权失败抛 :class:`PermissionDenied`，成功返回该角色权限集。"""
    perms = role_permissions(role)
    if permission not in perms:
        raise PermissionDenied(
            f"角色 {normalize_role(role)!r} 缺少权限 {permission!r}",
            code="PERMISSION_DENIED",
        )
    return perms


def canonical_json(obj: Any) -> str:
    """确定性 JSON 序列化：键排序、分隔符固定、集合/数据类可兜底。"""

    def default(value: Any) -> Any:
        if isinstance(value, (datetime,)):
            return value.isoformat()
        if isinstance(value, frozenset):
            return sorted(value)
        if hasattr(value, "to_dict"):
            return value.to_dict()
        return str(value)

    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        default=default,
    )


# ---------------------------------------------------------------------------
# 服务端时钟（修复点 1）
# ---------------------------------------------------------------------------


class ServerClock:
    """服务端时钟。

    生产环境默认取 ``time.time()``；测试/复现可传入固定 epoch 秒或
    自定义取值函数。固定时钟支持 :meth:`advance` 快进，用来确定性地
    复现“第三天/第八天”。

    到期判定只允许使用本时钟的读数；业务代码不得直接调用
    ``datetime.now()`` / ``time.time()`` 判定邀请有效期。
    """

    def __init__(self, now: Optional[float] = None, fn: Optional[Callable[[], float]] = None):
        if fn is not None:
            self._fn: Callable[[], float] = fn
            self._fixed: Optional[float] = None
        elif now is not None:
            self._fixed = float(now)
            self._fn = lambda: self._fixed  # type: ignore[assignment]
        else:
            self._fixed = None
            self._fn = time.time

    def now(self) -> float:
        """当前服务端时间（epoch 秒）。"""
        return float(self._fn())

    def advance(self, seconds: float) -> float:
        """快进固定时钟；真实时钟不可快进。返回快进后的读数。"""
        if self._fixed is None:
            raise RuntimeError("只有注入的固定时钟可以 advance；生产时钟不可回拨/快进")
        self._fixed += float(seconds)
        return self._fixed

    def iso(self, ts: Optional[float] = None) -> str:
        return _iso(self.now() if ts is None else ts)


# ---------------------------------------------------------------------------
# 原子名额计数（修复点 2）
# ---------------------------------------------------------------------------


class AtomicCounter:
    """名额原子计数器。

    等价于数据库里的原子条件更新::

        UPDATE invite SET used = used + 1
        WHERE id = ? AND used < max_uses;

    进程内用一把锁把“检查上限 + 自增”做成线性化操作；``reserve``
    失败抛 :class:`QuotaExceeded`，调用方据此拒绝加入。
    """

    def __init__(self, limit: Optional[int] = None, initial: int = 0):
        if limit is not None and (not isinstance(limit, int) or limit <= 0):
            raise ValueError("limit 必须是正整数或 None（不限名额）")
        if initial < 0:
            raise ValueError("initial 不能为负")
        self._lock = threading.Lock()
        self._limit: Optional[int] = None if limit is None else int(limit)
        self._used = int(initial)

    @property
    def limit(self) -> Optional[int]:
        return self._limit

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    @property
    def remaining(self) -> Optional[int]:
        with self._lock:
            return None if self._limit is None else max(0, self._limit - self._used)

    @property
    def full(self) -> bool:
        with self._lock:
            return self._limit is not None and self._used >= self._limit

    def reserve(self, count: int = 1) -> int:
        """原子占用 ``count`` 个名额，返回占用后的已用数；超额抛错。"""
        if count <= 0:
            raise ValueError("reserve 的 count 必须为正")
        with self._lock:
            if self._limit is not None and self._used + count > self._limit:
                raise QuotaExceeded(
                    f"名额已满：limit={self._limit} used={self._used} "
                    f"本次请求={count}",
                    code="QUOTA_EXCEEDED",
                )
            self._used += count
            return self._used

    def try_reserve(self, count: int = 1) -> bool:
        """不抛异常的占位版本，成功返回 True。"""
        try:
            self.reserve(count)
            return True
        except QuotaExceeded:
            return False

    def release(self, count: int = 1) -> int:
        """回滚名额（例如建成员失败时），不会减成负数。"""
        with self._lock:
            self._used = max(0, self._used - count)
            return self._used

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "used": self._used,
                "max_uses": self._limit,
                "remaining": None if self._limit is None else max(0, self._limit - self._used),
                "full": self._limit is not None and self._used >= self._limit,
            }


# ---------------------------------------------------------------------------
# 审计日志（修复点 6）
# ---------------------------------------------------------------------------


class AuditLog:
    """append-only 审计日志。

    每条记录带单调递增 ``seq`` 与服务端时间 ``ts``；只提供追加与查询，
    不提供修改/删除接口。查询返回副本，外部改不到内部记录。
    """

    def __init__(self, clock: Optional[ServerClock] = None):
        self._clock = clock or ServerClock()
        self._lock = threading.Lock()
        self._events: List[Dict[str, Any]] = []
        self._seq = 0

    def record(self, action: str, **fields: Any) -> Dict[str, Any]:
        with self._lock:
            self._seq += 1
            event: Dict[str, Any] = {
                "seq": self._seq,
                "ts": self._clock.now(),
                "action": str(action),
            }
            event.update(fields)
            self._events.append(dict(event))
            return dict(event)

    def query(
        self,
        *,
        action: Optional[str] = None,
        project_id: Any = None,
        invite_id: Any = None,
        user_id: Any = None,
        event_id: Any = None,
        since_seq: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        with self._lock:
            events = [dict(e) for e in self._events]
        out: List[Dict[str, Any]] = []
        for ev in events:
            if action is not None and ev.get("action") != action:
                continue
            if project_id is not None and str(ev.get("project_id")) != str(project_id):
                continue
            if invite_id is not None and ev.get("invite_id") != invite_id:
                continue
            if user_id is not None and ev.get("user_id") != user_id:
                continue
            if event_id is not None and ev.get("event_id") != event_id:
                continue
            if since_seq is not None and int(ev.get("seq", 0)) < int(since_seq):
                continue
            out.append(ev)
        if limit is not None:
            out = out[-int(limit):] if limit > 0 else []
        return out

    def all(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(e) for e in self._events]

    def actions_histogram(self) -> Dict[str, int]:
        hist: Dict[str, int] = {}
        for ev in self.all():
            hist[ev["action"]] = hist.get(ev["action"], 0) + 1
        return dict(sorted(hist.items()))

    def __len__(self) -> int:
        with self._lock:
            return len(self._events)


# ---------------------------------------------------------------------------
# 会话与吊销（修复点 4）
# ---------------------------------------------------------------------------


@dataclass
class Session:
    token: str
    user_id: str
    project_id: str
    issued_at: float
    revoked: bool = False
    revoke_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token": self.token,
            "user_id": self.user_id,
            "project_id": self.project_id,
            "issued_at": self.issued_at,
            "revoked": self.revoked,
            "revoke_reason": self.revoke_reason,
        }


class SessionRegistry:
    """会话令牌注册表，支持按用户/项目批量吊销。"""

    def __init__(
        self,
        clock: Optional[ServerClock] = None,
        token_factory: Optional[Callable[[], str]] = None,
    ):
        self._clock = clock or ServerClock()
        self._token_factory = token_factory or (lambda: "sess_" + secrets.token_urlsafe(24))
        self._lock = threading.RLock()
        self._sessions: Dict[str, Session] = {}
        self._by_user: Dict[tuple, set] = {}

    def create(self, user_id: Any, project_id: Any) -> str:
        token = self._token_factory()
        with self._lock:
            session = Session(
                token=token,
                user_id=str(user_id),
                project_id=str(project_id),
                issued_at=self._clock.now(),
            )
            self._sessions[token] = session
            self._by_user.setdefault((str(project_id), str(user_id)), set()).add(token)
        return token

    def get(self, token: Any) -> Optional[Session]:
        with self._lock:
            return self._sessions.get(str(token))

    def authenticate(self, token: Any) -> Session:
        """校验令牌；不存在抛 :class:`InvalidSession`，已吊销抛 :class:`SessionRevoked`。"""
        with self._lock:
            session = self._sessions.get(str(token))
            if session is None:
                raise InvalidSession("会话不存在或令牌无效", code="INVALID_SESSION")
            if session.revoked:
                raise SessionRevoked(
                    f"会话已失效：{session.revoke_reason or '成员已被移除'}",
                    code="SESSION_REVOKED",
                )
            return session

    def revoke(self, token: Any, reason: str = "revoked") -> bool:
        with self._lock:
            session = self._sessions.get(str(token))
            if session is None:
                return False
            session.revoked = True
            session.revoke_reason = reason
            return True

    def revoke_user(self, user_id: Any, project_id: Any, reason: str = "member_removed") -> int:
        """吊销某用户在某项目下的全部会话，返回实际吊销数。"""
        with self._lock:
            tokens = list(self._by_user.get((str(project_id), str(user_id)), set()))
            revoked = 0
            for token in tokens:
                session = self._sessions.get(token)
                if session is not None and not session.revoked:
                    session.revoked = True
                    session.revoke_reason = reason
                    revoked += 1
            return revoked

    def active_count(self, user_id: Any, project_id: Any) -> int:
        with self._lock:
            return sum(
                1
                for token in self._by_user.get((str(project_id), str(user_id)), set())
                if (s := self._sessions.get(token)) is not None and not s.revoked
            )


# ---------------------------------------------------------------------------
# 领域数据结构
# ---------------------------------------------------------------------------


@dataclass
class Invite:
    id: str
    token: str
    project_id: str
    role: str
    created_at: float
    expires_at: float
    ttl_seconds: float
    email: Optional[str] = None
    max_uses: Optional[int] = None
    used: int = 0
    status: str = STATUS_PENDING
    created_by: str = "admin-1"
    note: Optional[str] = None
    fulfilled: bool = False
    quota: Optional[AtomicCounter] = field(default=None, repr=False, compare=False)

    def to_dict(self) -> Dict[str, Any]:
        quota = self.quota.snapshot() if self.quota is not None else None
        return {
            "id": self.id,
            "invite_id": self.id,
            "token": self.token,
            "project_id": self.project_id,
            "email": self.email,
            "role": self.role,
            "status": self.status,
            "fulfilled": self.fulfilled,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "created_at_iso": _iso(self.created_at),
            "expires_at_iso": _iso(self.expires_at),
            "ttl_seconds": self.ttl_seconds,
            "ttl_days": self.ttl_seconds / DAY_SECONDS,
            "max_uses": self.max_uses,
            "used": self.used,
            "remaining": quota["remaining"] if quota else (
                None if self.max_uses is None else max(0, self.max_uses - self.used)
            ),
            "quota": quota,
            "created_by": self.created_by,
            "note": self.note,
        }


@dataclass
class Membership:
    project_id: str
    user_id: str
    role: str
    joined_at: float
    invite_id: str
    email: Optional[str] = None
    display_name: Optional[str] = None
    invited_by: Optional[str] = None
    active: bool = True

    def permissions(self) -> frozenset:
        return role_permissions(self.role)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "project_id": self.project_id,
            "user_id": self.user_id,
            "email": self.email,
            "display_name": self.display_name,
            "role": self.role,
            "permissions": sorted(self.permissions()),
            "joined_at": self.joined_at,
            "joined_at_iso": _iso(self.joined_at),
            "invite_id": self.invite_id,
            "invited_by": self.invited_by,
            "active": self.active,
        }


# ---------------------------------------------------------------------------
# 聚合根：邀请存储（内存实现，线程安全；接口按可替换为 SQLite/服务端实现设计）
# ---------------------------------------------------------------------------


class InviteStore:
    """邀请、成员、会话、审计的一致性边界。

    所有写操作都在同一把可重入锁内完成，配合 ``AtomicCounter`` 保证
    “名额检查 + 占用 + 建成员 + 审计”的原子性。
    """

    def __init__(
        self,
        clock: Optional[ServerClock] = None,
        *,
        token_factory: Optional[Callable[[], str]] = None,
        id_factory: Optional[Callable[[int], str]] = None,
        session_token_factory: Optional[Callable[[], str]] = None,
        base_url: str = DEFAULT_BASE_URL,
    ):
        self.clock = clock if isinstance(clock, ServerClock) else ServerClock(clock)
        self.base_url = base_url
        self._lock = threading.RLock()
        self._token_factory = token_factory or (lambda: "ivl_" + secrets.token_urlsafe(24))
        self._id_factory = id_factory or (lambda seq: f"inv_{seq:06d}")
        self._invite_seq = 0

        self.invites: Dict[str, Invite] = {}
        self._token_index: Dict[str, str] = {}
        # (project_id, normalized_email) -> invite_id，待接受邮箱去重索引。
        self._email_pending: Dict[tuple, str] = {}
        # (project_id, user_id) -> Membership
        self.members: Dict[tuple, Membership] = {}
        # (project_id, normalized_email) -> user_id
        self._email_user: Dict[tuple, str] = {}

        self.sessions = SessionRegistry(self.clock, token_factory=session_token_factory)
        self.audit = AuditLog(self.clock)
        self._join_event_ids: set = set()

    # -- 内部解析 ---------------------------------------------------------

    def _resolve_invite(self, ref: Any) -> Optional[Invite]:
        if isinstance(ref, Invite):
            return ref
        if isinstance(ref, dict):
            token = ref.get("token")
            if token is not None and str(token) in self._token_index:
                return self.invites[self._token_index[str(token)]]
            inv_id = ref.get("id") or ref.get("invite_id")
            if inv_id is not None and str(inv_id) in self.invites:
                return self.invites[str(inv_id)]
            return None
        if ref is None:
            return None
        key = str(ref)
        if key in self._token_index:
            return self.invites[self._token_index[key]]
        if key in self.invites:
            return self.invites[key]
        return None

    # -- 建邀请（邮箱去重 + 角色模板 + 服务端时钟） ------------------------

    def create_invite(
        self,
        project_id: Any = "proj-1",
        email: Any = None,
        role: Any = "editor",
        *,
        ttl_seconds: float = INVITE_TTL_SECONDS,
        max_uses: Optional[int] = None,
        created_by: Any = "admin-1",
        note: Optional[str] = None,
        invite_id: Optional[str] = None,
        token: Optional[str] = None,
    ) -> Dict[str, Any]:
        """创建邀请。

        同一项目下同一归一化邮箱已有“待接受且有效”的邀请时，复用原记录
        并在返回里标 ``deduplicated=True``，绝不产生第二条待接受记录。
        """
        with self._lock:
            pid = str(project_id)
            role_key = normalize_role(role)
            ttl = float(ttl_seconds)
            if ttl <= 0:
                raise InvalidInvite("有效期 ttl_seconds 必须为正数", code="INVALID_TTL")
            if max_uses is not None and (not isinstance(max_uses, int) or max_uses <= 0):
                raise InvalidInvite("max_uses 必须是正整数或 None", code="INVALID_QUOTA")
            email_key = normalize_email(email)

            # 修复点 5：按邮箱去重。
            if email_key is not None:
                dedup_key = (pid, email_key)
                existing_id = self._email_pending.get(dedup_key)
                if existing_id is not None:
                    existing = self.invites.get(existing_id)
                    if (
                        existing is not None
                        and existing.status == STATUS_PENDING
                        and not existing.fulfilled
                        and self._still_valid(existing)
                    ):
                        self.audit.record(
                            "invite.dedup_hit",
                            project_id=pid,
                            invite_id=existing.id,
                            token=existing.token,
                            email=email_key,
                            requested_role=role_key,
                            reused_role=existing.role,
                        )
                        result = existing.to_dict()
                        result["deduplicated"] = True
                        result["created"] = False
                        return result
                    # 旧记录已失效/已接受：把索引让位给新邀请。
                    self._email_pending.pop(dedup_key, None)

            self._invite_seq += 1
            inv_id = str(invite_id) if invite_id is not None else self._id_factory(self._invite_seq)
            if inv_id in self.invites:
                raise InvalidInvite(f"邀请 ID 已存在：{inv_id}", code="INVITE_ID_CONFLICT")
            inv_token = str(token) if token is not None else self._token_factory()
            if inv_token in self._token_index:
                raise InvalidInvite("邀请 token 冲突", code="TOKEN_CONFLICT")

            created_at = self.clock.now()
            invite = Invite(
                id=inv_id,
                token=inv_token,
                project_id=pid,
                role=role_key,
                created_at=created_at,
                expires_at=created_at + ttl,
                ttl_seconds=ttl,
                email=email_key,
                max_uses=max_uses,
                status=STATUS_PENDING,
                created_by=str(created_by),
                note=note,
                quota=AtomicCounter(limit=max_uses),
            )
            self.invites[inv_id] = invite
            self._token_index[inv_token] = inv_id
            if email_key is not None:
                self._email_pending[(pid, email_key)] = inv_id

            self.audit.record(
                "invite.created",
                project_id=pid,
                invite_id=inv_id,
                token=inv_token,
                email=email_key,
                role=role_key,
                permissions=sorted(role_permissions(role_key)),
                created_at=created_at,
                expires_at=invite.expires_at,
                ttl_seconds=ttl,
                max_uses=max_uses,
                created_by=str(created_by),
            )
            result = invite.to_dict()
            result["deduplicated"] = False
            result["created"] = True
            return result

    def _still_valid(self, invite: Invite, *, at: Optional[float] = None) -> bool:
        now = self.clock.now() if at is None else float(at)
        if invite.status != STATUS_PENDING or invite.fulfilled:
            return False
        if now >= invite.expires_at:
            return False
        if invite.quota is not None and invite.quota.full:
            return False
        return True

    # -- 加载与校验（服务端时钟） -----------------------------------------

    def load_invite(self, ref: Any) -> Optional[Dict[str, Any]]:
        """按 token 或 id 加载邀请快照；不存在返回 None。"""
        with self._lock:
            invite = self._resolve_invite(ref)
            return invite.to_dict() if invite is not None else None

    def list_invites(self, project_id: Any = None) -> List[Dict[str, Any]]:
        with self._lock:
            invites = list(self.invites.values())
            if project_id is not None:
                pid = str(project_id)
                invites = [i for i in invites if i.project_id == pid]
            return [i.to_dict() for i in sorted(invites, key=lambda i: (i.created_at, i.id))]

    def list_pending_invites(self, project_id: Any = None) -> List[Dict[str, Any]]:
        """待接受邀请列表（实时读存储，刷新即最新）。"""
        with self._lock:
            out = []
            for invite in self.invites.values():
                if project_id is not None and invite.project_id != str(project_id):
                    continue
                if invite.status == STATUS_PENDING and not invite.fulfilled:
                    out.append(invite.to_dict())
            return sorted(out, key=lambda d: (d["created_at"], d["id"]))

    def validate_invite(self, ref: Any) -> Dict[str, Any]:
        """校验邀请是否可加入。到期只按服务端时钟判定（修复点 1）。"""
        server_now = self.clock.now()
        with self._lock:
            invite = self._resolve_invite(ref)
            if invite is None:
                return {
                    "valid": False,
                    "code": "INVITE_NOT_FOUND",
                    "message": "邀请不存在或链接无效",
                    "server_time": server_now,
                }
            used = invite.quota.used if invite.quota is not None else invite.used
            verdict: Dict[str, Any] = {
                "valid": False,
                "code": "OK",
                "message": "邀请有效",
                "invite_id": invite.id,
                "token": invite.token,
                "project_id": invite.project_id,
                "role": invite.role,
                "permissions": sorted(role_permissions(invite.role)),
                "server_time": server_now,
                "server_time_iso": self.clock.iso(server_now),
                "created_at": invite.created_at,
                "expires_at": invite.expires_at,
                "expires_at_iso": self.clock.iso(invite.expires_at),
                "remaining_seconds": max(0.0, invite.expires_at - server_now),
                "used": used,
                "max_uses": invite.max_uses,
            }
            if invite.status == STATUS_REVOKED:
                verdict.update(valid=False, code="INVITE_REVOKED", message="邀请已被管理员撤销")
                return verdict
            if invite.status == STATUS_ACCEPTED or invite.fulfilled:
                verdict.update(valid=False, code="INVITE_ALREADY_ACCEPTED", message="该定向邀请已被接受")
                return verdict
            # 关键：用服务端时钟比较服务端写入的 expires_at，不看任何客户端时间。
            if server_now >= invite.expires_at:
                verdict.update(valid=False, code="INVITE_EXPIRED", message="邀请已超过有效期（按服务端时钟判定）")
                return verdict
            if invite.quota is not None and invite.quota.full:
                verdict.update(valid=False, code="QUOTA_EXCEEDED", message="邀请名额已满")
                return verdict
            verdict["valid"] = True
            return verdict

    def render_invite(
        self,
        ref: Any,
        *,
        base_url: Optional[str] = None,
        mask_address: bool = True,
    ) -> Optional[Dict[str, Any]]:
        """把邀请渲染成可分享的链接视图模型。"""
        with self._lock:
            invite = self._resolve_invite(ref)
            if invite is None:
                return None
            base = (base_url or self.base_url).rstrip("/")
            url = f"{base}/invite/{invite.token}"
            email_view = mask_email(invite.email) if (mask_address and invite.email) else invite.email
            return {
                "view": "invite_link",
                "invite_id": invite.id,
                "token": invite.token,
                "url": url,
                "link": url,
                "project_id": invite.project_id,
                "role": invite.role,
                "permissions": sorted(role_permissions(invite.role)),
                "email": email_view,
                "email_targeted": invite.email is not None,
                "link_type": "email" if invite.email is not None else "open",
                "created_at_iso": self.clock.iso(invite.created_at),
                "expires_at_iso": self.clock.iso(invite.expires_at),
                "ttl_days": invite.ttl_seconds / DAY_SECONDS,
                "max_uses": invite.max_uses,
                "used": invite.quota.used if invite.quota else invite.used,
                "server_time_iso": self.clock.iso(),
            }

    # -- 加入（原子名额 + 角色模板 + 审计） -------------------------------

    def join_invite(
        self,
        ref: Any,
        *,
        email: Any = None,
        user_id: Any = None,
        display_name: Optional[str] = None,
        event_id: Optional[str] = None,
        issue_session: bool = True,
    ) -> Dict[str, Any]:
        """接受邀请加入项目。

        成功返回 ``ok=True`` 与成员/权限/会话；任何业务拒绝都返回
        ``ok=False`` + 稳定 ``code``，不向调用方抛业务异常。
        """
        with self._lock:
            verdict = self.validate_invite(ref)
            if not verdict["valid"]:
                self.audit.record(
                    "member.join_denied",
                    invite_ref=str(ref),
                    code=verdict["code"],
                    message=verdict.get("message"),
                    server_time=verdict["server_time"],
                )
                return {
                    "ok": False,
                    "code": verdict["code"],
                    "message": verdict.get("message", "邀请不可用"),
                    "validation": verdict,
                }

            invite = self._resolve_invite(ref)
            assert invite is not None  # 校验通过时必然解析得到
            pid = invite.project_id
            request_email = normalize_email(email) if email is not None else None
            final_email = request_email if request_email is not None else invite.email

            if invite.email is not None and final_email is not None and final_email != invite.email:
                self.audit.record(
                    "member.join_denied",
                    project_id=pid,
                    invite_id=invite.id,
                    code="EMAIL_MISMATCH",
                    email=final_email,
                    expected_email=invite.email,
                )
                return {
                    "ok": False,
                    "code": "EMAIL_MISMATCH",
                    "message": "该邀请定向给其他邮箱，不能用当前邮箱加入",
                }

            # 事件幂等：同一个 event_id 的重复投递直接返回首次结果语义。
            if event_id is not None and event_id in self._join_event_ids:
                prior = self.audit.query(action="member.joined", event_id=event_id)
                return {
                    "ok": True,
                    "duplicate_event": True,
                    "message": "加入事件已处理，幂等返回",
                    "audit": prior[-1] if prior else None,
                }
            if event_id is not None:
                self._join_event_ids.add(event_id)

            # 解析用户身份：显式 user_id > 邮箱已映射用户 > 邮箱派生 > 随机。
            if user_id is None:
                if final_email is not None and (pid, final_email) in self._email_user:
                    user_id = self._email_user[(pid, final_email)]
                elif final_email is not None:
                    user_id = f"u_{secrets.token_hex(8)}"
                else:
                    user_id = f"u_{secrets.token_hex(8)}"
            uid = str(user_id)

            # 已是成员（重复点击/重复提交）：不重复占名额、不重复建成员。
            existing = self.members.get((pid, uid))
            if existing is not None and existing.active:
                self.audit.record(
                    "member.join_replayed",
                    project_id=pid,
                    invite_id=invite.id,
                    user_id=uid,
                    email=final_email,
                )
                return {
                    "ok": True,
                    "already_member": True,
                    "message": "该用户已是项目成员",
                    "membership": existing.to_dict(),
                    "permissions": sorted(existing.permissions()),
                    "quota": invite.quota.snapshot() if invite.quota else None,
                }

            # 修复点 2：原子占位。锁内 check-and-increment，并发下不会超卖。
            try:
                used = invite.quota.reserve(1) if invite.quota is not None else invite.used + 1
            except QuotaExceeded:
                self.audit.record(
                    "member.join_denied",
                    project_id=pid,
                    invite_id=invite.id,
                    code="QUOTA_EXCEEDED",
                    user_id=uid,
                    email=final_email,
                    used=invite.quota.used if invite.quota else invite.used,
                    max_uses=invite.max_uses,
                )
                return {
                    "ok": False,
                    "code": "QUOTA_EXCEEDED",
                    "message": f"邀请名额已满（上限 {invite.max_uses}）",
                    "quota": invite.quota.snapshot() if invite.quota else None,
                }
            invite.used = used

            # 修复点 3：成员角色直接盖邀请选定的模板角色，权限实时算。
            membership = Membership(
                project_id=pid,
                user_id=uid,
                role=invite.role,
                joined_at=self.clock.now(),
                invite_id=invite.id,
                email=final_email,
                display_name=display_name,
                invited_by=invite.created_by,
            )
            self.members[(pid, uid)] = membership
            if final_email is not None:
                self._email_user[(pid, final_email)] = uid

            session_token = self.sessions.create(uid, pid) if issue_session else None

            event = self.audit.record(
                "member.joined",
                event_id=event_id,
                project_id=pid,
                invite_id=invite.id,
                token=invite.token,
                user_id=uid,
                email=final_email,
                role=membership.role,
                permissions=sorted(membership.permissions()),
                seat=used,
                quota_limit=invite.max_uses,
                session_issued=bool(session_token),
                display_name=display_name,
            )

            # 定向邮箱邀请被目标邮箱接受后，这条待接受记录即 fulfilled。
            if invite.email is not None and final_email == invite.email:
                invite.fulfilled = True
                invite.status = STATUS_ACCEPTED

            return {
                "ok": True,
                "already_member": False,
                "membership": membership.to_dict(),
                "permissions": sorted(membership.permissions()),
                "session_token": session_token,
                "audit_seq": event["seq"],
                "quota": {
                    "used": used,
                    "max_uses": invite.max_uses,
                    "remaining": None if invite.max_uses is None else invite.max_uses - used,
                },
            }

    # -- 移除成员（删除关系 + 会话失效） ----------------------------------

    def remove_member(
        self,
        project_id: Any,
        user_id: Any,
        *,
        removed_by: Any = "admin-1",
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """移除成员并立即吊销其全部会话（修复点 4）。"""
        pid, uid = str(project_id), str(user_id)
        with self._lock:
            membership = self.members.pop((pid, uid), None)
            if membership is None:
                self.audit.record(
                    "member.remove_denied",
                    project_id=pid,
                    user_id=uid,
                    code="MEMBER_NOT_FOUND",
                    removed_by=str(removed_by),
                )
                return {
                    "ok": False,
                    "code": "MEMBER_NOT_FOUND",
                    "message": "成员不在项目中（可能已被移除）",
                    "sessions_revoked": 0,
                }
            if membership.email:
                self._email_user.pop((pid, membership.email), None)
            revoked = self.sessions.revoke_user(uid, pid, reason=reason or "member_removed")
            event = self.audit.record(
                "member.removed",
                project_id=pid,
                user_id=uid,
                email=membership.email,
                role=membership.role,
                removed_by=str(removed_by),
                reason=reason,
                sessions_revoked=revoked,
            )
            return {
                "ok": True,
                "code": "OK",
                "removed": membership.to_dict(),
                "sessions_revoked": revoked,
                "audit_seq": event["seq"],
            }

    def authenticate(self, token: Any) -> Dict[str, Any]:
        """校验会话令牌并确认成员关系仍在；移除后旧令牌必然失败。"""
        session = self.sessions.authenticate(token)  # 未知/吊销抛异常
        with self._lock:
            membership = self.members.get((session.project_id, session.user_id))
            if membership is None or not membership.active:
                self.sessions.revoke(token, reason="membership_removed")
                raise SessionRevoked("成员关系已不存在，会话失效", code="SESSION_REVOKED")
            return {
                "session": session.to_dict(),
                "member": membership.to_dict(),
                "permissions": sorted(membership.permissions()),
            }

    def list_members(self, project_id: Any) -> List[Dict[str, Any]]:
        """实时成员列表（无缓存），移除后刷新立即看不到该成员。"""
        pid = str(project_id)
        with self._lock:
            members = [m for (p, _u), m in self.members.items() if p == pid and m.active]
            return [
                m.to_dict()
                for m in sorted(members, key=lambda m: (m.joined_at, m.user_id))
            ]

    def revoke_invite(self, ref: Any, *, revoked_by: Any = "admin-1") -> Dict[str, Any]:
        """管理员撤销邀请链接。"""
        with self._lock:
            invite = self._resolve_invite(ref)
            if invite is None:
                return {"ok": False, "code": "INVITE_NOT_FOUND"}
            invite.status = STATUS_REVOKED
            self._email_pending.pop((invite.project_id, invite.email), None) if invite.email else None
            event = self.audit.record(
                "invite.revoked",
                project_id=invite.project_id,
                invite_id=invite.id,
                revoked_by=str(revoked_by),
            )
            return {"ok": True, "invite": invite.to_dict(), "audit_seq": event["seq"]}

    # -- 指标与重放 --------------------------------------------------------

    def metrics(self, project_id: Any = None) -> Dict[str, Any]:
        """聚合邀请/成员/审计指标（实时从存储与审计计算）。"""
        with self._lock:
            pid = None if project_id is None else str(project_id)
            invites = [i for i in self.invites.values() if pid is None or i.project_id == pid]
            members = [m for (p, _u), m in self.members.items() if pid is None or p == pid]
            events = self.audit.query(project_id=pid) if pid is not None else self.audit.all()
            hist: Dict[str, int] = {}
            for ev in events:
                hist[ev["action"]] = hist.get(ev["action"], 0) + 1
            active_sessions = sum(
                1
                for s in self.sessions._sessions.values()  # noqa: SLF001
                if not s.revoked and (pid is None or s.project_id == pid)
            )
            return {
                "project_id": pid,
                "server_time": self.clock.now(),
                "invites_total": len(invites),
                "invites_pending": sum(1 for i in invites if i.status == STATUS_PENDING),
                "invites_accepted": sum(1 for i in invites if i.status == STATUS_ACCEPTED),
                "invites_expired_state": sum(1 for i in invites if i.status == STATUS_EXPIRED),
                "invites_revoked": sum(1 for i in invites if i.status == STATUS_REVOKED),
                "members_active": len(members),
                "active_sessions": active_sessions,
                "quota_used_total": sum(i.quota.used if i.quota else i.used for i in invites),
                "invite_created": hist.get("invite.created", 0),
                "dedup_hits": hist.get("invite.dedup_hit", 0),
                "joins_ok": hist.get("member.joined", 0),
                "joins_denied": hist.get("member.join_denied", 0),
                "members_removed": hist.get("member.removed", 0),
                "sessions_revoked_total": sum(
                    int(e.get("sessions_revoked") or 0)
                    for e in events
                    if e.get("action") == "member.removed"
                ),
                "audit_events": len(self.audit),
                "actions": dict(sorted(hist.items())),
            }

    def replay_join_events(self, events: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        """按审计/事件记录重放加入。

        以 ``event_id`` 幂等：同一事件重复重放只计 duplicate，
        不会重复建成员或重复占名额。返回重放后的状态摘要。
        """
        applied = duplicates = denied = skipped = 0
        steps: List[Dict[str, Any]] = []
        for raw in events or []:
            if not isinstance(raw, dict):
                skipped += 1
                continue
            etype = raw.get("action") or raw.get("type") or "member.joined"
            if etype not in ("member.joined", "joined", "join"):
                skipped += 1
                continue
            event_id = raw.get("event_id")
            if event_id is not None and event_id in self._join_event_ids:
                duplicates += 1
                steps.append({"event_id": event_id, "result": "duplicate"})
                continue
            ref = raw.get("invite_id") or raw.get("token") or raw.get("invite")
            result = self.join_invite(
                ref,
                email=raw.get("email"),
                user_id=raw.get("user_id"),
                display_name=raw.get("display_name"),
                event_id=event_id,
                issue_session=bool(raw.get("issue_session", False)),
            )
            if result.get("ok"):
                if result.get("duplicate_event") or result.get("already_member"):
                    duplicates += 1
                else:
                    applied += 1
                steps.append({"event_id": event_id, "result": "applied",
                              "user_id": result.get("membership", {}).get("user_id")})
            else:
                denied += 1
                steps.append({"event_id": event_id, "result": "denied", "code": result.get("code")})
        return {
            "events": len(events or []),
            "applied": applied,
            "duplicates": duplicates,
            "denied": denied,
            "skipped": skipped,
            "members": len(self.members),
            "audit_events": len(self.audit),
            "steps": steps,
        }


# ---------------------------------------------------------------------------
# 模块级默认存储（流水线入口未显式传 store 时使用；容错任何误入的非 Store 值）
# ---------------------------------------------------------------------------

_default_lock = threading.RLock()
_default_store: Optional[InviteStore] = None


def get_default_store() -> InviteStore:
    global _default_store
    if _default_store is None:
        with _default_lock:
            if _default_store is None:
                _default_store = InviteStore()
    return _default_store


def _get_store(store: Any = None) -> InviteStore:
    """拿到可用存储：显式传 ``InviteStore`` 就用它；否则用模块单例。

    契约测试可能把整数 seed 误传到 ``store`` 形参，这里按类型判断，
    不因为 ``1`` 不是 Store 而抛异常。
    """
    if isinstance(store, InviteStore):
        return store
    return get_default_store()


# ---------------------------------------------------------------------------
# 自检报告小工具：六个 ivl_* 入口以 fn(1) 调用时返回可复核的逐项检查报告
# ---------------------------------------------------------------------------


class _Checks:
    def __init__(self) -> None:
        self.items: List[Dict[str, Any]] = []

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.items.append({"name": name, "ok": bool(ok), "detail": detail})

    @property
    def ok(self) -> bool:
        return all(item["ok"] for item in self.items)

    def report(self, entry: str, seed: Any, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        return {
            "entry": entry,
            "seed": seed,
            "ok": self.ok,
            "passed": sum(1 for item in self.items if item["ok"]),
            "total": len(self.items),
            "checks": self.items,
            "data": data or {},
        }


def _seed_from_args(args: tuple, kwargs: Dict[str, Any], default: int = 1) -> int:
    for value in args:
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    seed = kwargs.get("seed", default)
    return int(seed) if isinstance(seed, (int, float)) and not isinstance(seed, bool) else default


def _scenario_clock_t0() -> float:
    # 固定的“服务端当前时间”：2026-12-01T00:00:00Z，与题目七天叙事对齐。
    return datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc).timestamp()


# ---------------------------------------------------------------------------
# 修复点 1：ivl_server_clock
# ---------------------------------------------------------------------------


def _scn_server_clock(seed: int) -> Dict[str, Any]:
    checks = _Checks()
    t0 = _scenario_clock_t0()
    clock = ServerClock(now=t0)
    store = InviteStore(clock=clock)
    token = "ivl-clock-token"
    store.create_invite(
        project_id="proj-clock",
        email="clock@example.com",
        role="editor",
        ttl_seconds=INVITE_TTL_SECONDS,
        created_by="admin",
        invite_id="inv-clock",
        token=token,
    )

    clock.advance(3 * DAY_SECONDS)  # 服务端时钟走到第 3 天
    day3 = store.validate_invite(token)
    checks.add(
        "seven_day_invite_valid_on_day_3",
        day3["valid"] is True and abs(day3["remaining_seconds"] - 4 * DAY_SECONDS) < 1e-6,
        f"code={day3['code']} remaining={day3['remaining_seconds'] / DAY_SECONDS:.1f}d",
    )
    checks.add(
        "client_clock_never_used",
        clock.now() == t0 + 3 * DAY_SECONDS and day3["server_time"] == clock.now(),
        "到期判定只读取注入的服务端时钟，请求里没有客户端时间入口",
    )

    clock.advance(3 * DAY_SECONDS)  # 第 6 天
    day6 = store.validate_invite(token)
    checks.add(
        "valid_on_day_6_with_one_day_left",
        day6["valid"] is True and abs(day6["remaining_seconds"] - DAY_SECONDS) < 1e-6,
        f"remaining={day6['remaining_seconds'] / DAY_SECONDS:.1f}d",
    )

    clock.advance(DAY_SECONDS - 1)  # 第 6 天之后再走 1 天差 1 秒 -> 第 7 天届满前 1 秒
    before_deadline = store.validate_invite(token)
    checks.add("valid_one_second_before_deadline", before_deadline["valid"] is True
               and abs(before_deadline["remaining_seconds"] - 1.0) < 1e-6,
               f"remaining={before_deadline['remaining_seconds']:.0f}s")

    clock.advance(1)  # 恰好到 expires_at（第 7 天整）
    at_deadline = store.validate_invite(token)
    checks.add(
        "expired_at_exact_deadline_by_server_clock",
        (not at_deadline["valid"]) and at_deadline["code"] == "INVITE_EXPIRED",
        at_deadline["code"],
    )

    clock.advance(DAY_SECONDS)  # 第 8 天
    day8 = store.validate_invite(token)
    checks.add(
        "expired_on_day_8",
        (not day8["valid"]) and day8["code"] == "INVITE_EXPIRED" and day8["remaining_seconds"] == 0.0,
        f"code={day8['code']}",
    )

    # 真实系统时钟冒烟：默认时钟建七天邀请，当下必然有效且剩余约 7 天。
    real_store = InviteStore()
    real_inv = real_store.create_invite(project_id="proj-real-clock", ttl_seconds=INVITE_TTL_SECONDS)
    real_verdict = real_store.validate_invite(real_inv["token"])
    checks.add(
        "real_server_clock_seven_days_remain",
        real_verdict["valid"] is True
        and 6 * DAY_SECONDS < real_verdict["remaining_seconds"] <= INVITE_TTL_SECONDS,
        f"remaining={real_verdict['remaining_seconds'] / DAY_SECONDS:.2f}d",
    )
    return checks.report(
        "ivl_server_clock",
        seed,
        {"ttl_days": 7, "day3_code": day3["code"], "day8_code": day8["code"],
         "server_clock_basis": "epoch_seconds_utc"},
    )


def ivl_server_clock(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    """修复点 1 自检/演示：有效期按服务端时钟。

    契约调用 ``ivl_server_clock(1)`` 返回七天有效期在第 3/6/7/8 天的
    逐项判定报告。也可直接使用 :class:`ServerClock` 与
    :meth:`InviteStore.validate_invite` 接入真实流程。
    """
    seed = _seed_from_args(args, kwargs)
    return _scn_server_clock(seed)


# ---------------------------------------------------------------------------
# 修复点 2：ivl_atomic_quota
# ---------------------------------------------------------------------------


def _scn_atomic_quota(seed: int, limit: int, threads: int) -> Dict[str, Any]:
    checks = _Checks()

    # 原语级竞争：AtomicCounter 自身被多线程同时 reserve。
    counter_limit = 10
    counter = AtomicCounter(limit=counter_limit)

    def grab(_: int) -> bool:
        return counter.try_reserve()

    with ThreadPoolExecutor(max_workers=20) as pool:
        counter_wins = sum(1 for won in pool.map(grab, range(20)) if won)
    checks.add(
        "atomic_counter_no_oversell_under_threads",
        counter_wins == counter_limit and counter.used == counter_limit,
        f"wins={counter_wins} used={counter.used} limit={counter_limit}",
    )

    # 端到端：群链接 max_uses=limit，threads 个线程同时加入。
    store = InviteStore()
    token = "ivl-quota-token"
    store.create_invite(
        project_id="proj-quota",
        role="editor",
        max_uses=limit,
        invite_id="inv-quota",
        token=token,
        ttl_seconds=INVITE_TTL_SECONDS,
    )

    def join_one(i: int) -> Dict[str, Any]:
        return store.join_invite(
            token,
            email=f"quota{i}@example.com",
            user_id=f"u-quota-{i:03d}",
            event_id=f"evt-quota-{i}",
        )

    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = list(pool.map(join_one, range(threads)))
    successes = [r for r in results if r.get("ok")]
    denials = [r for r in results if not r.get("ok")]
    codes: Dict[str, int] = {}
    for r in denials:
        codes[r.get("code", "?")] = codes.get(r.get("code", "?"), 0) + 1

    checks.add(
        "concurrent_joins_success_count_equals_limit",
        len(successes) == limit,
        f"success={len(successes)} limit={limit} threads={threads}",
    )
    checks.add(
        "overflow_joins_rejected_by_atomic_count",
        len(denials) == threads - limit and all(r.get("code") == "QUOTA_EXCEEDED" for r in denials),
        f"denied={len(denials)} codes={codes}",
    )
    checks.add(
        "member_list_and_counter_never_exceed_limit",
        len(store.list_members("proj-quota")) == limit
        and store.invites["inv-quota"].quota.used == limit,  # type: ignore[union-attr]
        f"members={len(store.list_members('proj-quota'))} "
        f"used={store.invites['inv-quota'].quota.used}",  # type: ignore[union-attr]
    )
    checks.add(
        "every_successful_join_has_audit_record",
        len(store.audit.query(action="member.joined")) == limit,
        f"joined_audit={len(store.audit.query(action='member.joined'))}",
    )
    return checks.report(
        "ivl_atomic_quota",
        seed,
        {"limit": limit, "threads": threads, "success": len(successes),
         "denied": len(denials), "deny_codes": codes, "counter_wins": counter_wins},
    )


def ivl_atomic_quota(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    """修复点 2 自检/演示：名额按原子计数。

    ``ivl_atomic_quota(1)`` 以名额上限 1、12 个并发加入跑竞争；
    也可用关键字 ``ivl_atomic_quota(limit=5, threads=20)`` 指定规模，
    或直接对 :class:`AtomicCounter` / :meth:`InviteStore.join_invite`
    做并发压测。
    """
    limit = int(kwargs.pop("limit", args[0] if args else 5))
    threads = int(kwargs.pop("threads", kwargs.pop("workers", None) or max(12, limit * 3)))
    seed = _seed_from_args(args, kwargs)
    return _scn_atomic_quota(seed, limit=max(1, limit), threads=max(2, threads))


# ---------------------------------------------------------------------------
# 修复点 3：ivl_role_template
# ---------------------------------------------------------------------------


def _scn_role_template(seed: int) -> Dict[str, Any]:
    checks = _Checks()
    clock = ServerClock(now=_scenario_clock_t0())
    store = InviteStore(clock=clock)
    pid = f"proj-role-{seed}"

    editor_inv = store.create_invite(
        project_id=pid, email=f"editor{seed}@example.com", role="editor",
        invite_id=f"inv-editor-{seed}", token=f"tok-editor-{seed}",
    )
    editor_join = store.join_invite(
        editor_inv["token"], email=f"editor{seed}@example.com", user_id=f"u-editor-{seed}",
        event_id=f"evt-editor-{seed}",
    )
    editor_perms = set(editor_join["permissions"])
    checks.add(
        "editor_invite_grants_project_edit_from_template",
        editor_join["ok"] and PERM_EDIT in editor_perms and PERM_READ in editor_perms,
        f"role={editor_join['membership']['role']} perms={sorted(editor_perms)}",
    )
    checks.add(
        "editor_template_does_not_grant_member_removal",
        PERM_MEMBER_REMOVE not in editor_perms and PERM_MEMBER_INVITE not in editor_perms,
        "编辑角色不含成员管理权限",
    )

    viewer_inv = store.create_invite(
        project_id=pid, email=f"viewer{seed}@example.com", role="viewer",
        invite_id=f"inv-viewer-{seed}", token=f"tok-viewer-{seed}",
    )
    viewer_join = store.join_invite(
        viewer_inv["token"], email=f"viewer{seed}@example.com", user_id=f"u-viewer-{seed}",
        event_id=f"evt-viewer-{seed}",
    )
    viewer_perms = set(viewer_join["permissions"])
    checks.add(
        "viewer_invite_is_read_only",
        viewer_join["ok"] and viewer_perms == {PERM_READ} and PERM_EDIT not in viewer_perms,
        f"perms={sorted(viewer_perms)}",
    )
    checks.add(
        "accepted_role_matches_invite_setting",
        editor_join["membership"]["role"] == "editor"
        and viewer_join["membership"]["role"] == "viewer",
        "成员角色直接取自邀请选定的模板，不存在落库硬编码只读",
    )
    checks.add(
        "role_can_is_single_source_of_truth",
        role_can("editor", PERM_EDIT) is True
        and role_can("viewer", PERM_EDIT) is False
        and role_can("admin", PERM_MEMBER_REMOVE) is True,
        "role_permissions/role_can 统一读 ROLE_TEMPLATES",
    )
    checks.add("chinese_role_alias_normalized", normalize_role("编辑") == "editor"
               and normalize_role("管理员") == "admin", normalize_role("编辑"))

    unknown_ok = False
    try:
        normalize_role("superuser-xyz")
    except InviteError:
        unknown_ok = True
    checks.add("unknown_role_rejected", unknown_ok, "未知角色模板抛 InvalidInvite")

    denied_ok = False
    try:
        require_permission("viewer", PERM_EDIT)
    except PermissionDenied:
        denied_ok = True
    checks.add("require_permission_raises_for_viewer_edit", denied_ok, "鉴权入口对越权操作抛 PermissionDenied")

    # 加入后用会话鉴权视角再算一次权限，保证运行时也是模板实时结果。
    auth = store.authenticate(editor_join["session_token"])
    checks.add(
        "authenticated_session_carries_template_permissions",
        PERM_EDIT in auth["permissions"] and auth["member"]["user_id"] == f"u-editor-{seed}",
        f"auth_perms={auth['permissions']}",
    )
    return checks.report(
        "ivl_role_template",
        seed,
        {"editor_permissions": sorted(ROLE_TEMPLATES["editor"]),
         "viewer_permissions": sorted(ROLE_TEMPLATES["viewer"]),
         "admin_permissions": sorted(ROLE_TEMPLATES["admin"])},
    )


def ivl_role_template(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    """修复点 3 自检/演示：权限按角色模板。"""
    seed = _seed_from_args(args, kwargs)
    return _scn_role_template(seed)


# ---------------------------------------------------------------------------
# 修复点 4：ivl_session_revoke
# ---------------------------------------------------------------------------


def _scn_session_revoke(seed: int) -> Dict[str, Any]:
    checks = _Checks()
    store = InviteStore(clock=ServerClock(now=_scenario_clock_t0()))
    pid = f"proj-session-{seed}"
    victim = f"u-victim-{seed}"
    other = f"u-other-{seed}"

    invite = store.create_invite(
        project_id=pid, role="editor", invite_id=f"inv-sess-{seed}", token=f"tok-sess-{seed}",
    )
    joined = store.join_invite(invite["token"], user_id=victim, email=f"victim{seed}@example.com",
                               event_id=f"evt-victim-{seed}")
    token_main = joined["session_token"]
    token_device2 = store.sessions.create(victim, pid)
    token_device3 = store.sessions.create(victim, pid)

    other_join = store.join_invite(invite["token"], user_id=other, email=f"other{seed}@example.com",
                                   event_id=f"evt-other-{seed}")
    token_other = other_join["session_token"]

    checks.add("victim_session_works_before_removal",
               store.authenticate(token_main)["member"]["user_id"] == victim, "移除前会话可用")
    checks.add("other_member_session_works",
               store.authenticate(token_other)["member"]["user_id"] == other, "对照成员会话可用")
    checks.add("member_list_contains_victim_before",
               any(m["user_id"] == victim for m in store.list_members(pid)), "移除前列表有该成员")

    removal = store.remove_member(pid, victim, removed_by="admin-1", reason="offboard")
    checks.add(
        "removal_ok_and_revokes_all_user_sessions",
        removal["ok"] is True and removal["sessions_revoked"] == 3,
        f"sessions_revoked={removal.get('sessions_revoked')}",
    )

    members_after = store.list_members(pid)  # 等价于对方刷新页面后重新拉列表
    checks.add(
        "refreshed_member_list_excludes_removed_user",
        all(m["user_id"] != victim for m in members_after)
        and any(m["user_id"] == other for m in members_after),
        f"members={[m['user_id'] for m in members_after]}",
    )

    for label, token in (("main", token_main), ("device2", token_device2), ("device3", token_device3)):
        try:
            store.authenticate(token)
            checks.add(f"old_token_{label}_rejected", False, "旧令牌仍可鉴权")
        except SessionRevoked:
            checks.add(f"old_token_{label}_rejected", True, "SessionRevoked")
        except Exception as exc:  # noqa: BLE001
            checks.add(f"old_token_{label}_rejected", False, f"{type(exc).__name__}: {exc}")

    try:
        store.authenticate(token_other)
        other_alive = True
    except Exception:  # noqa: BLE001
        other_alive = False
    checks.add("other_member_session_unaffected", other_alive, "吊销按用户隔离，不影响其他成员")

    removal_audit = store.audit.query(action="member.removed", user_id=victim)
    checks.add(
        "removal_audited_with_revoked_count",
        len(removal_audit) == 1 and removal_audit[0].get("sessions_revoked") == 3,
        f"audit={removal_audit[-1] if removal_audit else None}",
    )
    return checks.report(
        "ivl_session_revoke",
        seed,
        {"sessions_revoked": removal.get("sessions_revoked"),
         "members_after": [m["user_id"] for m in members_after]},
    )


def ivl_session_revoke(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    """修复点 4 自检/演示：移除按会话失效。"""
    seed = _seed_from_args(args, kwargs)
    return _scn_session_revoke(seed)


# ---------------------------------------------------------------------------
# 修复点 5：ivl_email_dedup
# ---------------------------------------------------------------------------


def _scn_email_dedup(seed: int) -> Dict[str, Any]:
    checks = _Checks()
    store = InviteStore(clock=ServerClock(now=_scenario_clock_t0()))
    pid = f"proj-dedup-{seed}"
    email = f"Dup.User+{seed}@Example.COM"
    variant = f"  dup.user+{seed}@example.com  "

    first = store.create_invite(project_id=pid, email=email, role="editor",
                               invite_id=f"inv-dedup-{seed}", token=f"tok-dedup-{seed}")
    second = store.create_invite(project_id=pid, email=variant, role="viewer")

    checks.add(
        "normalized_email_identical",
        normalize_email(email) == normalize_email(variant) == f"dup.user+{seed}@example.com",
        f"normalized={normalize_email(email)!r}",
    )
    checks.add(
        "duplicate_invite_reuses_same_record",
        second["id"] == first["id"] and second["token"] == first["token"],
        f"first={first['id']} second={second['id']}",
    )
    checks.add("second_create_marked_deduplicated", second.get("deduplicated") is True
               and second.get("created") is False, str(second.get("deduplicated")))
    checks.add("reused_record_keeps_first_role_setting", second["role"] == "editor", second["role"])

    pending = [i for i in store.list_pending_invites(pid)
               if normalize_email(i.get("email")) == normalize_email(email)]
    checks.add("exactly_one_pending_record_for_email", len(pending) == 1, f"pending={len(pending)}")

    created_events = store.audit.query(action="invite.created", project_id=pid)
    dedup_events = store.audit.query(action="invite.dedup_hit", project_id=pid)
    checks.add("audit_has_one_create_and_one_dedup_hit",
               len(created_events) == 1 and len(dedup_events) == 1,
               f"created={len(created_events)} dedup={len(dedup_events)}")

    other_project = store.create_invite(project_id=f"{pid}-other", email=email, role="editor")
    checks.add(
        "same_email_in_different_project_is_separate",
        other_project["id"] != first["id"] and other_project.get("deduplicated") is False,
        f"other={other_project['id']}",
    )

    # 目标邮箱接受后，旧待接受记录 fulfilled；再次邀请产生新记录而不是报错。
    joined = store.join_invite(first["token"], email=normalize_email(email), user_id=f"u-dup-{seed}")
    checks.add("target_email_can_accept", joined["ok"] is True, joined.get("code", "ok"))
    re_invite = store.create_invite(project_id=pid, email=email, role="editor")
    checks.add(
        "reinvite_after_acceptance_creates_new_pending",
        re_invite["id"] != first["id"] and re_invite.get("deduplicated") is False,
        f"new={re_invite['id']}",
    )
    return checks.report(
        "ivl_email_dedup",
        seed,
        {"first_invite_id": first["id"], "second_invite_id": second["id"],
         "pending_for_email": len(pending), "normalized_email": normalize_email(email)},
    )


def ivl_email_dedup(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    """修复点 5 自检/演示：重复按邮箱去重。"""
    seed = _seed_from_args(args, kwargs)
    return _scn_email_dedup(seed)


# ---------------------------------------------------------------------------
# 修复点 6：ivl_audit_log
# ---------------------------------------------------------------------------


def _scn_audit_log(seed: int) -> Dict[str, Any]:
    checks = _Checks()
    clock = ServerClock(now=_scenario_clock_t0())
    store = InviteStore(clock=clock)
    pid = f"proj-audit-{seed}"
    invite = store.create_invite(
        project_id=pid, email=f"audit{seed}@example.com", role="editor",
        invite_id=f"inv-audit-{seed}", token=f"tok-audit-{seed}",
    )
    joined = store.join_invite(
        invite["token"], email=f"audit{seed}@example.com", user_id=f"u-audit-{seed}",
        event_id=f"evt-audit-{seed}",
    )
    denied = store.join_invite("tok-does-not-exist", user_id=f"u-ghost-{seed}")

    events = store.audit.all()
    actions = [e["action"] for e in events]
    checks.add("audit_records_invite_created", "invite.created" in actions, str(actions))
    checks.add("audit_records_successful_join", "member.joined" in actions, str(actions))
    checks.add("audit_records_denied_join", "member.join_denied" in actions and denied["ok"] is False,
               denied.get("code"))

    joined_events = store.audit.query(action="member.joined", project_id=pid)
    check_ev = joined_events[0] if joined_events else {}
    checks.add(
        "join_record_has_seq_server_time_and_context",
        isinstance(check_ev.get("seq"), int) and check_ev.get("ts") == clock.now()
        and check_ev.get("project_id") == pid
        and check_ev.get("invite_id") == invite["id"]
        and check_ev.get("user_id") == f"u-audit-{seed}"
        and check_ev.get("role") == "editor"
        and check_ev.get("event_id") == f"evt-audit-{seed}",
        canonical_json(check_ev)[:300],
    )
    seqs = [e["seq"] for e in events]
    checks.add("audit_seq_monotonic_and_unique", seqs == sorted(seqs) and len(set(seqs)) == len(seqs),
               str(seqs))

    snapshot = store.audit.all()
    snapshot[0]["seq"] = 999999  # 篡改返回副本
    checks.add("audit_query_returns_copies_append_only",
               store.audit.all()[0]["seq"] != 999999 and len(store.audit) == len(events),
               f"log_len={len(store.audit)}")

    queried = store.audit.query(action="member.joined", user_id=f"u-audit-{seed}")
    checks.add("audit_query_filters_by_action_and_user", len(queried) == 1
               and queried[0]["event_id"] == f"evt-audit-{seed}", f"hits={len(queried)}")
    return checks.report(
        "ivl_audit_log",
        seed,
        {"event_count": len(events), "actions": store.audit.actions_histogram(),
         "join_audit_seq": joined.get("audit_seq")},
    )


def ivl_audit_log(*args: Any, **kwargs: Any) -> Dict[str, Any]:
    """修复点 6 自检/演示：加入按审计记录。"""
    seed = _seed_from_args(args, kwargs)
    return _scn_audit_log(seed)


# ---------------------------------------------------------------------------
# 九个流水线入口（真实可用；fn(1) 冒烟时按各自容错路径返回领域结构）
# ---------------------------------------------------------------------------


def load_invite(ref: Any = None, *, store: Any = None) -> Dict[str, Any]:
    """加载邀请快照。

    真实用法::

        inv = load_invite("ivl_xxx", store=store)      # 按 token/id
        inv = load_invite("inv_000001", store=store)

    未传 ``store`` 时使用模块级默认存储；查不到返回
    ``{"ok": False, "code": "INVITE_NOT_FOUND", ...}``，不抛异常。
    契约调用 ``load_invite(1)`` 时 ``ref=1``，走同一条容错路径。
    """
    s = _get_store(store)
    if ref is None:
        invites = s.list_invites()
        return {"ok": True, "found": len(invites) > 0, "total": len(invites), "invites": invites}
    invite = s.load_invite(ref)
    if invite is None:
        return {
            "ok": False,
            "found": False,
            "ref": str(ref),
            "code": "INVITE_NOT_FOUND",
            "message": "未找到对应邀请（可先 build_invite 并传入同一 store）",
            "invite": None,
        }
    return {"ok": True, "found": True, "ref": str(ref), "invite": invite}


def build_invite(
    project_id: Any = "proj-default",
    email: Any = None,
    role: Any = "editor",
    *,
    ttl_seconds: float = INVITE_TTL_SECONDS,
    max_uses: Optional[int] = None,
    created_by: Any = "admin-1",
    store: Any = None,
    **kwargs: Any,
) -> Dict[str, Any]:
    """建模并创建邀请（内部走去重、角色模板、服务端时钟与审计）。

    ``build_invite(1)`` 即 ``project_id=1`` 在模块默认存储里建一条默认
    七天、editor 角色的开放邀请，返回邀请字典（永不为 None）。
    """
    s = _get_store(store)
    return s.create_invite(
        project_id=project_id,
        email=email,
        role=role,
        ttl_seconds=ttl_seconds,
        max_uses=max_uses,
        created_by=created_by,
        note=kwargs.get("note"),
        invite_id=kwargs.get("invite_id"),
        token=kwargs.get("token"),
    )


def render_invite(payload: Any = None, *, store: Any = None, base_url: str = DEFAULT_BASE_URL) -> Dict[str, Any]:
    """把邀请（token/id/快照字典）渲染成链接视图模型；无效输入返回兜底视图。"""
    s = _get_store(store)
    ref: Any = payload
    if isinstance(payload, dict):
        ref = payload.get("token") or payload.get("id") or payload.get("invite_id") or payload
    view = s.render_invite(ref, base_url=base_url) if ref is not None else None
    if view is None:
        return {
            "view": "invite_unavailable",
            "ok": False,
            "code": "INVITE_NOT_FOUND",
            "title": "邀请链接无效或已失效",
            "url": None,
            "rows": [],
            "message": "请联系管理员重新生成邀请链接",
        }
    view["ok"] = True
    return view


def validate_invite(ref: Any = None, *, store: Any = None) -> Dict[str, Any]:
    """校验邀请（有效期按服务端时钟、名额按原子计数、状态机）。

    任何输入都返回结构化判定；``validate_invite(1)`` 对默认存储里
    不存在的引用返回 ``code=INVITE_NOT_FOUND`` 的判定字典。
    """
    s = _get_store(store)
    if ref is None:
        return {"valid": False, "code": "INVITE_NOT_FOUND", "message": "缺少邀请引用"}
    return s.validate_invite(ref)


def metrics_invite(project_id: Any = None, *, store: Any = None) -> Dict[str, Any]:
    """返回邀请模块实时指标（建邀请/去重/加入/拒绝/移除/审计计数）。"""
    s = _get_store(store)
    return s.metrics(project_id)


def audit_invite(store: Any = None, *, action: Optional[str] = None, **filters: Any) -> Dict[str, Any]:
    """查询审计轨迹并附动作直方图。

    兼容 ``audit_invite(store)``、``audit_invite(action="member.joined")``
    与契约调用 ``audit_invite(1)``（整数被 ``_get_store`` 当作非 Store，
    回退模块默认存储）。
    """
    s = _get_store(store)
    records = s.audit.query(action=action, **filters) if action is not None else s.audit.all()
    return {
        "ok": True,
        "count": len(records),
        "actions": s.audit.actions_histogram(),
        "records": records,
    }


def fallback_invite(error: Any = None) -> Dict[str, Any]:
    """降级响应：任何异常/错误码都映射成调用方可展示的兜底结构，不抛异常。"""
    if isinstance(error, dict):
        code = str(error.get("code") or "INVITE_UNAVAILABLE")
        message = str(error.get("message") or "")
    elif isinstance(error, InviteError):
        code = error.code
        message = str(error)
    elif error is None:
        code, message = "INVITE_UNAVAILABLE", ""
    else:
        code, message = "INVITE_UNAVAILABLE", str(error)
    messages = {
        "INVITE_EXPIRED": "邀请链接已过期，请联系管理员重新生成。",
        "QUOTA_EXCEEDED": "邀请名额已满，可联系管理员扩大人数上限。",
        "INVITE_NOT_FOUND": "邀请链接无效或已被撤销。",
        "INVITE_REVOKED": "该邀请已被管理员撤销。",
        "INVITE_ALREADY_ACCEPTED": "该邀请已被接受，无需重复加入。",
        "EMAIL_MISMATCH": "该邀请仅限受邀邮箱使用。",
        "SESSION_REVOKED": "登录状态已失效，请重新登录后再操作。",
        "INVALID_SESSION": "登录状态无效，请重新登录。",
        "PERMISSION_DENIED": "当前角色没有执行该操作的权限。",
        "MEMBER_NOT_FOUND": "成员已不在项目中。",
    }
    retryable = code in ("SESSION_REVOKED", "INVALID_SESSION", "INVITE_UNAVAILABLE")
    return {
        "ok": False,
        "fallback": True,
        "code": code,
        "message": message or messages.get(code, "邀请服务暂时不可用，请稍后重试。"),
        "user_message": messages.get(code, "邀请服务暂时不可用，请稍后重试。"),
        "retryable": retryable,
        "action": "re-login" if retryable else "contact-admin",
    }


def determinism_invite(records: Any = None) -> Dict[str, Any]:
    """确定性输出：把任意邀请/事件记录规范化后按稳定键排序并给出签名。

    同样的输入永远得到同样的顺序与签名，消除随机遍历顺序对渲染、
    快照和重放的影响。契约调用 ``determinism_invite(1)`` 会把 ``1``
    包成一条记录参与建模，返回非空结构。
    """
    if records is None:
        raw_records: List[Any] = []
    elif isinstance(records, (list, tuple)):
        raw_records = list(records)
    else:
        raw_records = [records]

    modeled: List[Dict[str, Any]] = []
    for item in raw_records:
        if isinstance(item, dict):
            model = {
                "kind": str(item.get("kind") or item.get("action") or item.get("type") or "invite_record"),
                "id": str(item.get("id") or item.get("invite_id") or item.get("event_id") or ""),
                "email": normalize_email(item.get("email")) or "",
                "role": normalize_role(item.get("role") or "editor"),
                "ts": float(item.get("ts") or item.get("created_at") or 0.0),
            }
        else:
            model = {"kind": "scalar", "id": str(item), "email": "", "role": "editor", "ts": 0.0}
        modeled.append(model)
    modeled.sort(key=lambda m: (m["kind"], m["ts"], m["id"], m["email"]))
    signature = hashlib.sha256(canonical_json(modeled).encode("utf-8")).hexdigest()[:16]
    return {"ok": True, "records": modeled, "count": len(modeled), "signature": signature}


def replay_invite(events: Any = None, store: Any = None) -> Dict[str, Any]:
    """按顺序重放邀请/加入事件，返回重放后的状态快照。

    支持 ``member.joined`` 事件（含 ``invite_id``/``token``、
    ``user_id``、``email``、``event_id``），以 ``event_id`` 幂等。
    未传 ``events`` 时返回当前存储快照；契约调用 ``replay_invite(1)``
    把整数当作单条非事件输入安全跳过。
    """
    s = _get_store(store)
    if events is None:
        event_list: List[Dict[str, Any]] = []
    elif isinstance(events, (list, tuple)):
        event_list = list(events)
    else:
        event_list = [events]

    replay_result = s.replay_join_events(event_list)
    all_members = [m.to_dict() for m in sorted(s.members.values(), key=lambda m: (m.project_id, m.joined_at, m.user_id))]
    return {
        "ok": True,
        "replay": replay_result,
        "members": all_members,
        "metrics": s.metrics(),
        "audit": s.audit.all(),
    }
