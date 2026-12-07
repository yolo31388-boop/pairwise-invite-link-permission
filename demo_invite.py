#!/usr/bin/env python3
"""邀请链接与成员权限：六个故障修复点的端到端自检演示。

直接运行：

    python3 demo_invite.py

脚本只用标准库，按用户反馈的六个场景逐项验证修复，全部通过时
打印 ``DEMO RESULT: ALL PASSED`` 并以 0 退出；任一检查失败以 1 退出。
输出使用 ASCII，避免不同控制台代码页下的中文编码问题；中文说明见
``fullstack/invite.py`` 模块文档与 ``tests/test_fixes.py``。
"""

from __future__ import annotations

import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fullstack.invite import (
    DAY_SECONDS,
    INVITE_TTL_SECONDS,
    InviteStore,
    ServerClock,
    SessionRevoked,
    ivl_atomic_quota,
    ivl_audit_log,
    ivl_email_dedup,
    ivl_role_template,
    ivl_server_clock,
    ivl_session_revoke,
)

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc).timestamp()
failures: list[str] = []


def check(tag: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"[{tag}] {status} {detail}")
    if not ok:
        failures.append(f"{tag}: {detail}")


def run_entry_reports() -> None:
    """六个 ivl_* 入口的内置自检报告必须全部 ok。"""
    print("== 1. built-in self-check reports for the six fix entries ==")
    reports = [
        ("ivl_server_clock", ivl_server_clock(1)),
        ("ivl_atomic_quota(limit=5,threads=24)", ivl_atomic_quota(limit=5, threads=24)),
        ("ivl_role_template", ivl_role_template(1)),
        ("ivl_session_revoke", ivl_session_revoke(1)),
        ("ivl_email_dedup", ivl_email_dedup(1)),
        ("ivl_audit_log", ivl_audit_log(1)),
    ]
    for name, report in reports:
        check(f"entry::{name}", report.get("ok") is True,
              f"checks {report.get('passed')}/{report.get('total')}")
        for item in report.get("checks", []):
            if not item["ok"]:
                check(f"entry::{name}::{item['name']}", False, item.get("detail", ""))


def scenario_server_clock() -> None:
    print("== 2. expiry follows the SERVER clock (7d invite, expired on day 3 before) ==")
    clock = ServerClock(now=T0)
    store = InviteStore(clock=clock)
    inv = store.create_invite(
        project_id="proj-clock", email="clock@example.com", role="editor",
        ttl_seconds=INVITE_TTL_SECONDS, invite_id="inv-clock", token="link-clock",
    )
    clock.advance(3 * DAY_SECONDS)
    day3 = store.validate_invite("link-clock")
    check("clock/day3-still-valid", day3["valid"] and abs(day3["remaining_seconds"] - 4 * DAY_SECONDS) < 1,
          f"code={day3['code']} remaining={day3['remaining_seconds'] / DAY_SECONDS:.2f}d")
    clock.advance(5 * DAY_SECONDS)  # day 8
    day8 = store.validate_invite("link-clock")
    check("clock/day8-expired", (not day8["valid"]) and day8["code"] == "INVITE_EXPIRED",
          f"code={day8['code']} expires_at={inv['expires_at']:.0f}")


def scenario_atomic_quota() -> None:
    print("== 3. shared group link: atomic quota (max 5, 30 concurrent joins) ==")
    limit, threads = 5, 30
    store = InviteStore()
    store.create_invite(project_id="group", role="editor", max_uses=limit,
                        invite_id="inv-quota", token="link-quota")
    barrier = threading.Barrier(threads)

    def join(i: int) -> dict:
        barrier.wait()
        return store.join_invite("link-quota", email=f"g{i}@example.com",
                                 user_id=f"g{i:02d}", event_id=f"q{i}")

    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = list(pool.map(join, range(threads)))
    ok = [r for r in results if r.get("ok")]
    denied = [r for r in results if not r.get("ok")]
    check("quota/exactly-limit-accepted", len(ok) == limit, f"accepted={len(ok)} limit={limit}")
    check("quota/overflow-rejected", len(denied) == threads - limit
          and all(r["code"] == "QUOTA_EXCEEDED" for r in denied),
          f"rejected={len(denied)}")
    check("quota/member-list-bound", len(store.list_members("group")) == limit,
          f"members={len(store.list_members('group'))}")


def scenario_role_template() -> None:
    print("== 4. role template drives permissions (editor setting must allow edit) ==")
    store = InviteStore()
    ed = store.create_invite(project_id="proj-role", email="ed@example.com",
                             role="editor", token="link-editor")
    joined = store.join_invite("link-editor", email="ed@example.com", user_id="u-ed")
    check("role/editor-can-edit", "project:edit" in joined["permissions"],
          f"permissions={joined['permissions']}")
    vw = store.create_invite(project_id="proj-role", email="vw@example.com",
                             role="viewer", token="link-viewer")
    vjoined = store.join_invite("link-viewer", email="vw@example.com", user_id="u-vw")
    check("role/viewer-read-only", vjoined["permissions"] == ["project:read"],
          f"permissions={vjoined['permissions']}")
    check("role/authenticated-edit-works",
          "project:edit" in store.authenticate(joined["session_token"])["permissions"],
          "session authorization computed from template")


def scenario_session_revoke() -> None:
    print("== 5. removal invalidates sessions and refreshes the member list ==")
    store = InviteStore()
    store.create_invite(project_id="proj-sess", role="editor", token="link-sess")
    victim = store.join_invite("link-sess", user_id="victim", email="victim@example.com")
    token = victim["session_token"]
    extra = store.sessions.create("victim", "proj-sess")
    check("session/works-before-removal", store.authenticate(token)["member"]["user_id"] == "victim", "")
    removal = store.remove_member("proj-sess", "victim", removed_by="admin")
    check("session/revoke-count", removal["sessions_revoked"] == 2,
          f"revoked={removal['sessions_revoked']}")
    members = store.list_members("proj-sess")
    check("session/list-refreshed", all(m["user_id"] != "victim" for m in members),
          f"members={[m['user_id'] for m in members]}")
    for label, old in (("join-token", token), ("extra-device-token", extra)):
        try:
            store.authenticate(old)
            check(f"session/{label}-rejected", False, "old token still authenticates")
        except SessionRevoked:
            check(f"session/{label}-rejected", True, "SessionRevoked")


def scenario_email_dedup() -> None:
    print("== 6. duplicate email invite collapses to one pending record ==")
    store = InviteStore()
    first = store.create_invite(project_id="proj-mail", email="Lin@Example.com ",
                                role="editor", invite_id="inv-mail", token="link-mail")
    second = store.create_invite(project_id="proj-mail", email="lin@example.com", role="viewer")
    check("dedup/same-record", second["id"] == first["id"] == "inv-mail"
          and second.get("deduplicated") is True,
          f"first={first['id']} second={second['id']}")
    pending = store.list_pending_invites("proj-mail")
    check("dedup/one-pending-row", len(pending) == 1, f"pending={len(pending)}")
    check("dedup/audit-hit", len(store.audit.query(action="invite.dedup_hit")) == 1,
          "invite.dedup_hit recorded")


def scenario_audit_and_replay() -> None:
    print("== 7. joins are audited and join events replay idempotently ==")
    store = InviteStore()
    store.create_invite(project_id="proj-audit", role="editor", max_uses=10,
                        invite_id="inv-audit", token="link-audit")
    store.join_invite("link-audit", user_id="u1", email="1@x.com", event_id="e1")
    store.join_invite("link-audit", user_id="u2", email="2@x.com", event_id="e2")
    actions = store.audit.actions_histogram()
    check("audit/join-recorded", actions.get("member.joined") == 2, f"actions={actions}")

    events = [
        {"event_id": "r1", "invite_id": "inv-audit", "user_id": "u3", "email": "3@x.com"},
        {"event_id": "r2", "invite_id": "inv-audit", "user_id": "u4", "email": "4@x.com"},
        {"event_id": "r1", "invite_id": "inv-audit", "user_id": "u3", "email": "3@x.com"},
    ]
    first = store.replay_join_events(events)
    second = store.replay_join_events(events)
    check("replay/applied-once", first["applied"] == 2 and first["duplicates"] == 1,
          f"first={first}")
    check("replay/idempotent", second["applied"] == 0 and second["duplicates"] == 3,
          f"second applied={second['applied']} dup={second['duplicates']}")
    check("replay/members-stable", len(store.list_members("proj-audit")) == 4,
          f"members={len(store.list_members('proj-audit'))}")

    metrics = store.metrics("proj-audit")
    check("metrics/consistent", metrics["joins_ok"] == 4 and metrics["members_active"] == 4,
          f"joins_ok={metrics['joins_ok']} members={metrics['members_active']}")


def main() -> int:
    run_entry_reports()
    scenario_server_clock()
    scenario_atomic_quota()
    scenario_role_template()
    scenario_session_revoke()
    scenario_email_dedup()
    scenario_audit_and_replay()

    print()
    if failures:
        print(f"DEMO RESULT: FAILED ({len(failures)} check(s))")
        for item in failures:
            print("  -", item)
        return 1
    print("DEMO RESULT: ALL PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
