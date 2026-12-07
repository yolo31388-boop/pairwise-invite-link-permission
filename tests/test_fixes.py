"""六个线上故障的场景回归测试。

与 ``test_invite.py`` 的 15 个契约冒烟用例互补：这里直接驱动
``InviteStore`` 验证六条修复原则的真实行为，包括多线程并发抢名额。
全部只用标准库 + pytest，无外部依赖。
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest

import fullstack.invite as inv
from fullstack.invite import (
    DAY_SECONDS,
    INVITE_TTL_SECONDS,
    AtomicCounter,
    InviteStore,
    ServerClock,
    SessionRevoked,
    PermissionDenied,
    normalize_email,
    role_can,
    require_permission,
)

ALL_ENTRY_NAMES = [
    "ivl_server_clock",
    "ivl_atomic_quota",
    "ivl_role_template",
    "ivl_session_revoke",
    "ivl_email_dedup",
    "ivl_audit_log",
    "load_invite",
    "build_invite",
    "render_invite",
    "validate_invite",
    "metrics_invite",
    "audit_invite",
    "fallback_invite",
    "determinism_invite",
    "replay_invite",
]

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()


# ---------------------------------------------------------------------------
# 入口契约：15 个函数 fn(1) 都必须可用；六个修复自检报告必须全绿
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ALL_ENTRY_NAMES)
def test_all_entries_smoke_with_seed_one(name):
    result = getattr(inv, name)(1)
    assert result is not None
    assert isinstance(result, dict)


@pytest.mark.parametrize(
    "name",
    [
        "ivl_server_clock",
        "ivl_atomic_quota",
        "ivl_role_template",
        "ivl_session_revoke",
        "ivl_email_dedup",
        "ivl_audit_log",
    ],
)
def test_six_fix_self_check_reports_all_green(name):
    report = getattr(inv, name)(1)
    assert report["ok"] is True, [c for c in report["checks"] if not c["ok"]]
    assert report["total"] >= 5


def test_atomic_quota_entry_scale_parameter():
    report = inv.ivl_atomic_quota(limit=4, threads=20)
    assert report["ok"] is True
    assert report["data"]["success"] == 4
    assert report["data"]["denied"] == 16


# ---------------------------------------------------------------------------
# 修复 1：有效期按服务端时钟
# ---------------------------------------------------------------------------


def test_seven_day_invite_valid_on_day_three_by_server_clock():
    clock = ServerClock(now=T0)
    store = InviteStore(clock=clock)
    created = store.create_invite(
        project_id="p", email="a@example.com", role="editor",
        ttl_seconds=INVITE_TTL_SECONDS, invite_id="i1", token="t1",
    )
    assert created["expires_at"] - created["created_at"] == pytest.approx(7 * DAY_SECONDS)

    clock.advance(3 * DAY_SECONDS)
    verdict = store.validate_invite("t1")
    assert verdict["valid"] is True
    assert verdict["code"] == "OK"
    assert verdict["remaining_seconds"] == pytest.approx(4 * DAY_SECONDS)

    clock.advance(3 * DAY_SECONDS)  # 第 6 天
    assert store.validate_invite("t1")["valid"] is True

    clock.advance(DAY_SECONDS)  # 第 7 天整 -> 到期
    expired = store.validate_invite("t1")
    assert expired["valid"] is False
    assert expired["code"] == "INVITE_EXPIRED"

    clock.advance(DAY_SECONDS)  # 第 8 天
    day8 = store.validate_invite("t1")
    assert day8["code"] == "INVITE_EXPIRED"
    assert day8["remaining_seconds"] == 0.0


def test_expiry_does_not_depend_on_client_time():
    # 校验接口根本不接受客户端时间；服务端时钟停在第 3 天，无论调用方
    # 如何描述“现在”，判定都以 clock.now() 为准。
    clock = ServerClock(now=T0)
    store = InviteStore(clock=clock)
    store.create_invite(project_id="p", ttl_seconds=INVITE_TTL_SECONDS, token="t")
    clock.advance(3 * DAY_SECONDS)
    assert store.validate_invite({"token": "t", "client_now": T0 + 999 * DAY_SECONDS})["valid"] is True


def test_real_clock_default_ttl_is_seven_days():
    store = InviteStore()
    inv = store.create_invite(project_id="p")
    verdict = store.validate_invite(inv["token"])
    assert verdict["valid"] is True
    assert 6 * DAY_SECONDS < verdict["remaining_seconds"] <= INVITE_TTL_SECONDS


# ---------------------------------------------------------------------------
# 修复 2：名额按原子计数（并发）
# ---------------------------------------------------------------------------


def test_atomic_counter_never_oversells_under_threads():
    counter = AtomicCounter(limit=10)
    barrier = threading.Barrier(20)

    def grab(_):
        barrier.wait()
        return counter.try_reserve()

    with ThreadPoolExecutor(max_workers=20) as pool:
        wins = list(pool.map(grab, range(20)))
    assert sum(wins) == 10
    assert counter.used == 10
    assert counter.remaining == 0
    assert counter.full is True


def test_concurrent_link_joins_respect_max_uses():
    limit, threads = 8, 40
    store = InviteStore()
    store.create_invite(
        project_id="group", role="editor", max_uses=limit,
        invite_id="link1", token="link-token",
    )
    barrier = threading.Barrier(threads)

    def join(i):
        barrier.wait()
        return store.join_invite(
            "link-token",
            email=f"group{i}@example.com",
            user_id=f"u{i:03d}",
            event_id=f"e{i}",
        )

    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = list(pool.map(join, range(threads)))

    ok = [r for r in results if r["ok"]]
    denied = [r for r in results if not r["ok"]]
    assert len(ok) == limit
    assert len(denied) == threads - limit
    assert all(r["code"] == "QUOTA_EXCEEDED" for r in denied)
    assert len(store.list_members("group")) == limit
    assert store.invites["link1"].quota.used == limit  # type: ignore[union-attr]
    assert len(store.audit.query(action="member.joined")) == limit
    denied_audit = store.audit.query(action="member.join_denied")
    assert len(denied_audit) == threads - limit
    assert all(e.get("code") == "QUOTA_EXCEEDED" for e in denied_audit)


def test_duplicate_submit_same_user_does_not_consume_seat():
    store = InviteStore()
    inv = store.create_invite(project_id="p", max_uses=2, token="t")
    first = store.join_invite("t", user_id="u1", email="u1@example.com")
    second = store.join_invite("t", user_id="u1", email="u1@example.com")
    assert first["ok"] is True and second["ok"] is True
    assert second.get("already_member") is True
    assert store.invites[inv["id"]].quota.used == 1  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# 修复 3：权限按角色模板
# ---------------------------------------------------------------------------


def test_editor_invitee_gets_edit_permissions_from_template():
    store = InviteStore()
    inv = store.create_invite(project_id="proj", email="ed@example.com", role="editor", token="te")
    result = store.join_invite("te", email="ed@example.com", user_id="ued")
    assert result["ok"] is True
    assert result["membership"]["role"] == "editor"
    assert "project:read" in result["permissions"]
    assert "project:edit" in result["permissions"]
    assert "member:remove" not in result["permissions"]

    auth = store.authenticate(result["session_token"])
    assert role_can(auth["member"]["role"], "project:edit") is True
    assert require_permission("editor", "project:edit")


def test_viewer_invitee_is_read_only():
    store = InviteStore()
    store.create_invite(project_id="proj", email="v@example.com", role="viewer", token="tv")
    result = store.join_invite("tv", email="v@example.com", user_id="uv")
    assert result["permissions"] == ["project:read"]
    assert role_can("viewer", "project:edit") is False
    with pytest.raises(PermissionDenied):
        require_permission("viewer", "project:edit")


def test_role_aliases_and_unknown_role():
    assert normalize_email("  Foo.Bar@Example.COM ") == "foo.bar@example.com"
    assert inv.normalize_role("编辑") == "editor"
    assert inv.normalize_role("管理员") == "admin"
    with pytest.raises(inv.InviteError):
        inv.normalize_role("ghost-role")


# ---------------------------------------------------------------------------
# 修复 4：移除按会话失效
# ---------------------------------------------------------------------------


def test_remove_member_deletes_listing_and_revokes_sessions():
    store = InviteStore()
    store.create_invite(project_id="proj", role="editor", token="t")
    joined = store.join_invite("t", user_id="victim", email="v@example.com")
    token = joined["session_token"]
    extra = store.sessions.create("victim", "proj")
    other = store.join_invite("t", user_id="other", email="o@example.com")

    assert store.authenticate(token)["member"]["user_id"] == "victim"

    removal = store.remove_member("proj", "victim", removed_by="admin")
    assert removal["ok"] is True
    assert removal["sessions_revoked"] == 2  # 加入时签发的 + 额外设备

    # 刷新页面等价于重新拉列表：被移除者消失，其他人还在。
    members = store.list_members("proj")
    assert [m["user_id"] for m in members] == ["other"]

    for old_token in (token, extra):
        with pytest.raises(SessionRevoked):
            store.authenticate(old_token)

    # 不影响其他成员会话。
    assert store.authenticate(other["session_token"])["member"]["user_id"] == "other"

    removed_audit = store.audit.query(action="member.removed", user_id="victim")
    assert len(removed_audit) == 1
    assert removed_audit[0]["sessions_revoked"] == 2


def test_remove_unknown_member_is_structured_failure():
    store = InviteStore()
    result = store.remove_member("proj", "ghost")
    assert result["ok"] is False
    assert result["code"] == "MEMBER_NOT_FOUND"


# ---------------------------------------------------------------------------
# 修复 5：重复按邮箱去重
# ---------------------------------------------------------------------------


def test_duplicate_email_invite_collapses_to_one_pending_record():
    store = InviteStore()
    first = store.create_invite(
        project_id="proj", email="Lin@Example.com ", role="editor",
        invite_id="i1", token="t1",
    )
    second = store.create_invite(
        project_id="proj", email="lin@example.com", role="viewer",
        invite_id="i2-should-not-win", token="t2-should-not-win",
    )
    assert second["id"] == first["id"] == "i1"
    assert second["token"] == "t1"
    assert second["deduplicated"] is True
    assert second["role"] == "editor"  # 保留首次设置

    pending = store.list_pending_invites("proj")
    assert len(pending) == 1
    assert pending[0]["email"] == "lin@example.com"

    assert len(store.audit.query(action="invite.created")) == 1
    assert len(store.audit.query(action="invite.dedup_hit")) == 1


def test_same_email_in_different_projects_is_separate():
    store = InviteStore()
    a = store.create_invite(project_id="p1", email="x@example.com", invite_id="a")
    b = store.create_invite(project_id="p2", email="x@example.com", invite_id="b")
    assert a["id"] != b["id"]
    assert len(store.list_pending_invites("p1")) == 1
    assert len(store.list_pending_invites("p2")) == 1


# ---------------------------------------------------------------------------
# 修复 6：加入按审计记录 + 幂等重放
# ---------------------------------------------------------------------------


def test_join_writes_append_only_audit_trail():
    store = InviteStore(clock=ServerClock(now=T0))
    inv = store.create_invite(project_id="p", email="a@example.com", role="editor", token="t")
    joined = store.join_invite("t", email="a@example.com", user_id="u1", event_id="e1")
    store.join_invite("missing-token")  # 被拒也要留痕

    events = store.audit.all()
    actions = [e["action"] for e in events]
    assert "invite.created" in actions
    assert "member.joined" in actions
    assert "member.join_denied" in actions

    join_ev = store.audit.query(action="member.joined")[0]
    assert join_ev["seq"] == joined["audit_seq"]
    assert join_ev["ts"] == T0
    assert join_ev["project_id"] == "p"
    assert join_ev["invite_id"] == inv["id"]
    assert join_ev["role"] == "editor"
    assert join_ev["event_id"] == "e1"

    seqs = [e["seq"] for e in events]
    assert seqs == sorted(set(seqs))

    # 返回副本，外部篡改不影响日志。
    snapshot = store.audit.all()
    snapshot[0]["seq"] = 9999
    assert store.audit.all()[0]["seq"] != 9999


def test_replay_join_events_is_idempotent_and_quota_safe():
    store = InviteStore()
    store.create_invite(project_id="p", role="editor", max_uses=10,
                        invite_id="inv-r", token="tok-r")
    events = [
        {"event_id": "e1", "invite_id": "inv-r", "user_id": "u1", "email": "1@x.com"},
        {"event_id": "e2", "invite_id": "inv-r", "user_id": "u2", "email": "2@x.com"},
        {"event_id": "e3", "invite_id": "inv-r", "user_id": "u3", "email": "3@x.com"},
        {"event_id": "e2", "invite_id": "inv-r", "user_id": "u2", "email": "2@x.com"},  # 重复投递
        {"event_id": "e4", "invite_id": "inv-r", "user_id": "u4", "email": "4@x.com"},
        {"event_id": "e1", "invite_id": "inv-r", "user_id": "u1", "email": "1@x.com"},  # 重复投递
    ]
    first = store.replay_join_events(events)
    assert first["applied"] == 4
    assert first["duplicates"] == 2
    assert len(store.list_members("p")) == 4
    assert store.invites["inv-r"].quota.used == 4  # type: ignore[union-attr]

    second = store.replay_join_events(events)
    assert second["applied"] == 0
    assert second["duplicates"] == 6
    assert len(store.list_members("p")) == 4
    assert store.invites["inv-r"].quota.used == 4  # type: ignore[union-attr]
    assert len(store.audit.query(action="member.joined")) == 4


# ---------------------------------------------------------------------------
# 流水线九入口端到端
# ---------------------------------------------------------------------------


def test_pipeline_stages_end_to_end():
    store = InviteStore()

    built = inv.build_invite(
        project_id="e2e", email="e2e@example.com", role="editor",
        max_uses=3, store=store, invite_id="inv-e2e", token="tok-e2e",
    )
    assert built["id"] == "inv-e2e"
    assert built["ttl_days"] == pytest.approx(7.0)

    loaded = inv.load_invite("tok-e2e", store=store)
    assert loaded["found"] is True and loaded["invite"]["id"] == "inv-e2e"

    view = inv.render_invite("tok-e2e", store=store, base_url="https://app.test")
    assert view["url"] == "https://app.test/invite/tok-e2e"
    assert "project:edit" in view["permissions"]

    verdict = inv.validate_invite("tok-e2e", store=store)
    assert verdict["valid"] is True

    result = store.join_invite("tok-e2e", email="e2e@example.com", user_id="u-e2e", event_id="ev1")
    assert result["ok"] is True

    metrics = inv.metrics_invite("e2e", store=store)
    assert metrics["joins_ok"] == 1
    assert metrics["members_active"] == 1
    assert metrics["dedup_hits"] == 0

    audit = inv.audit_invite(store=store, action="member.joined")
    assert audit["count"] == 1
    assert audit["records"][0]["user_id"] == "u-e2e"

    fallback = inv.fallback_invite({"code": "QUOTA_EXCEEDED", "message": "full"})
    assert fallback["fallback"] is True
    assert fallback["code"] == "QUOTA_EXCEEDED"
    assert "名额" in fallback["user_message"]

    deterministic = inv.determinism_invite([
        {"id": "b", "action": "member.joined", "ts": 2, "role": "editor"},
        {"id": "a", "action": "invite.created", "ts": 1, "role": "viewer"},
    ])
    again = inv.determinism_invite([
        {"id": "b", "action": "member.joined", "ts": 2, "role": "editor"},
        {"id": "a", "action": "invite.created", "ts": 1, "role": "viewer"},
    ])
    assert deterministic["signature"] == again["signature"]
    assert [r["id"] for r in deterministic["records"]] == ["a", "b"]

    replay_store = InviteStore()
    replay_store.create_invite(
        project_id="e2e-replay", role="editor", max_uses=5,
        invite_id="inv-r", token="tok-r",
    )
    replay = inv.replay_invite(
        [{"event_id": "r1", "invite_id": "inv-r", "user_id": "u-r1", "email": "r1@x.com"}],
        store=replay_store,
    )
    assert replay["replay"]["applied"] == 1
    assert replay["replay"]["duplicates"] == 0
    assert len(replay["members"]) == 1


def test_render_invalid_ref_returns_fallback_view():
    view = inv.render_invite("does-not-exist", store=InviteStore())
    assert view["view"] == "invite_unavailable"
    assert view["ok"] is False


def test_load_missing_returns_envelope_not_none():
    result = inv.load_invite("nope", store=InviteStore())
    assert result["found"] is False
    assert result["code"] == "INVITE_NOT_FOUND"


def test_audit_entry_tolerates_integer_smoke_arg():
    # 契约调用 audit_invite(1)：整数被容错回退到默认存储，不抛异常。
    result = inv.audit_invite(1)
    assert isinstance(result, dict) and result["ok"] is True
    assert isinstance(result["records"], list)
