# pairwise-invite-link-permission

## 领域

应用开发 —— 邀请链接与成员权限（Python 3，标准库实现，无外部依赖）。

## 问题与修复对照

管理员生成邀请链接后连续出现六类故障，核心模块 `fullstack/invite.py` 逐条修复：

| 线上现象 | 修复原则 | 实现位置 |
| --- | --- | --- |
| 链接设七天有效，第三天就提示过期 | 有效期按服务端时钟 | `ServerClock`；`InviteStore.validate_invite` 只用 `clock.now()` 比较服务端写入的 `expires_at`（epoch 秒），不读客户端时间；入口 `ivl_server_clock` |
| 链接转发到群里，超过人数上限仍能加入 | 名额按原子计数 | `AtomicCounter.reserve`（锁内 check-and-increment）；`InviteStore.join_invite` 在存储锁内完成校验+占位+建成员+审计；入口 `ivl_atomic_quota` |
| 受邀用户只能看、无法编辑，权限和设置不一致 | 权限按角色模板 | `ROLE_TEMPLATES`（viewer/editor/admin/owner）是权限唯一来源；建邀请选定 `role`，接受时盖到成员关系，权限实时计算；入口 `ivl_role_template` |
| 移除成员后刷新列表仍在、旧会话还能用 | 移除按会话失效 | `remove_member` 删除成员关系与邮箱索引，并经 `SessionRegistry.revoke_user` 吊销该用户在项目内全部令牌；`authenticate` 对旧令牌抛 `SessionRevoked`；入口 `ivl_session_revoke` |
| 同一邮箱重复邀请出现两条待接受记录 | 重复按邮箱去重 | 建邀请前按 `(project_id, normalize_email)` 查待接受索引，命中且有效则复用原记录（`deduplicated=True`）；入口 `ivl_email_dedup` |
| 成员加入无留痕、无法追溯 | 加入按审计记录 | append-only `AuditLog` 记录 `invite.created`/`invite.dedup_hit`/`member.joined`/`member.join_denied`/`member.removed`，带单调 `seq` 与服务端时间；加入事件 `event_id` 可幂等重放；入口 `ivl_audit_log`、`replay_invite` |

其余九个入口 `load_invite`、`build_invite`、`render_invite`、`validate_invite`、
`metrics_invite`、`audit_invite`、`fallback_invite`、`determinism_invite`、
`replay_invite` 覆盖邀请生命周期的加载、建模、渲染、校验、指标、审计查询、
降级、确定性输出与事件重放。

## 目录

- `fullstack/__init__.py`
- `fullstack/invite.py`：核心领域模块，15 个入口全部实现，另含 `InviteStore`、
  `ServerClock`、`AtomicCounter`、`AuditLog`、`SessionRegistry`、角色模板等可复用构件
- `tests/test_invite.py`：原始 15 个参数化契约用例（未修改）
- `tests/test_fixes.py`：新增的场景回归，含 40+ 条具体断言（服务端时钟边界、
  40 线程并发抢名额、角色模板、会话吊销、邮箱去重、审计与幂等重放、流水线端到端）
- `demo_invite.py`：可直接运行的六场景端到端自检，全部通过输出 `DEMO RESULT: ALL PASSED`

## 运行

```bash
# 全部测试（原始 15 契约 + 新增场景回归）
python3 -m pytest -q

# 只跑原始契约
python3 -m pytest tests/test_invite.py -q

# 端到端演示（退出码 0 表示全部检查通过）
python3 demo_invite.py
```

## 最小用法

```python
from fullstack.invite import InviteStore

store = InviteStore()
inv = store.create_invite(
    project_id="proj-1",
    email="editor@example.com",
    role="editor",          # 按角色模板授予 project:read + project:edit
    ttl_seconds=7 * 24 * 3600,
    max_uses=10,            # 群链接人数上限，原子计数
)
print(store.validate_invite(inv["token"]))
print(store.join_invite(inv["token"], email="editor@example.com"))
print(store.list_members("proj-1"))

store.remove_member("proj-1", "u_xxx")   # 同时吊销该成员全部会话
```

所有状态为进程内内存实现、线程安全；接口按可替换为数据库/服务端实现设计
（`AtomicCounter` 的语义等价于带 `WHERE used < max_uses` 条件的原子 UPDATE）。
