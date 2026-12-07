import pytest
import fullstack.invite as mod

CASES = [
    ("ivl_server_clock", (1,)),
    ("ivl_atomic_quota", (1,)),
    ("ivl_role_template", (1,)),
    ("ivl_session_revoke", (1,)),
    ("ivl_email_dedup", (1,)),
    ("ivl_audit_log", (1,)),
    ("load_invite", (1,)),
    ("build_invite", (1,)),
    ("render_invite", (1,)),
    ("validate_invite", (1,)),
    ("metrics_invite", (1,)),
    ("audit_invite", (1,)),
    ("fallback_invite", (1,)),
    ("determinism_invite", (1,)),
    ("replay_invite", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
