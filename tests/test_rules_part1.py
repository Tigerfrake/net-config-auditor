from netaudit.models import Severity
from netaudit.parser import Config
from netaudit.rules import NOT_PRESENT, RULES


def run(rule_id: str, text: str):
    """Run a single rule against a config snippet and return its raw hits."""
    meta = next(m for m in RULES if m.rule_id == rule_id)
    return meta.fn(Config(text, name="R1"))


def test_registry_has_expected_rules():
    ids = {m.rule_id for m in RULES}
    expected = {f"NET-{n:03d}" for n in range(1, 12)} | {"NET-020"}
    assert expected <= ids


# ---- NET-001: telnet on VTY
def test_telnet_on_vty_flagged():
    hits = run("NET-001", "line vty 0 4\n transport input telnet\n")
    assert len(hits) == 1
    assert hits[0][0] == 2  # line number of the offending command


def test_ssh_only_vty_passes():
    assert run("NET-001", "line vty 0 4\n transport input ssh\n") == []


def test_missing_transport_input_is_medium():
    hits = run("NET-001", "line vty 0 4\n login local\n")
    assert len(hits) == 1
    assert hits[0][2] == Severity.MEDIUM


# ---- NET-002: VTY access-class
def test_vty_without_access_class_flagged():
    assert len(run("NET-002", "line vty 0 4\n transport input ssh\n")) == 1


def test_vty_with_access_class_passes():
    assert run("NET-002", "line vty 0 4\n access-class 10 in\n") == []


# ---- NET-003: exec-timeout
def test_exec_timeout_missing():
    assert len(run("NET-003", "line vty 0 4\n transport input ssh\n")) == 1


def test_exec_timeout_zero_zero():
    hits = run("NET-003", "line vty 0 4\n exec-timeout 0 0\n")
    assert len(hits) == 1
    assert "never expire" in hits[0][1]


def test_exec_timeout_ok():
    assert run("NET-003", "line vty 0 4\n exec-timeout 5 0\n") == []


# ---- NET-004: SSH v2
def test_ssh_v2_missing():
    assert run("NET-004", "hostname R1\n") == [(None, NOT_PRESENT)]


def test_ssh_v2_present():
    assert run("NET-004", "ip ssh version 2\n") == []


# ---- NET-005 / 006 / 007: enable credentials
def test_enable_password_flagged():
    assert len(run("NET-005", "enable password cisco\n")) == 1


def test_enable_secret_passes():
    text = "enable secret 9 $9$abcdef\n"
    assert run("NET-005", text) == []
    assert run("NET-006", text) == []


def test_missing_enable_secret():
    assert run("NET-006", "hostname R1\n") == [(None, NOT_PRESENT)]


def test_weak_secret_type():
    hits = run("NET-007", "enable secret 5 $1$abcd$xyz\n")
    assert len(hits) == 1
    assert "$1$" not in hits[0][1]  # hash must not leak into the report


# ---- NET-008: local users
def test_user_cleartext_password_flagged():
    hits = run("NET-008", "username admin privilege 15 password 0 cisco\n")
    assert len(hits) == 1
    assert "cisco" not in hits[0][1]  # password must be redacted


def test_user_secret_passes():
    assert run("NET-008", "username admin privilege 15 secret 9 $9$abc\n") == []


# ---- NET-020: SNMP
def test_snmp_default_community():
    hits = run("NET-020", "snmp-server community public RO\n")
    assert len(hits) == 1
    assert hits[0][2] == Severity.HIGH


def test_snmp_rw_community_is_masked():
    hits = run("NET-020", "snmp-server community Xk9vQ2mZ RW\n")
    assert len(hits) == 1
    assert hits[0][2] == Severity.HIGH
    assert "Xk9vQ2mZ" not in hits[0][1]  # real community string must be masked


def test_snmp_ro_without_acl():
    hits = run("NET-020", "snmp-server community Xk9vQ2mZ RO\n")
    assert len(hits) == 1
    assert hits[0][2] == Severity.MEDIUM


def test_snmp_ro_with_acl_passes():
    assert run("NET-020", "snmp-server community Xk9vQ2mZ RO 10\n") == []


# ---- NET-011: HTTP server
def test_http_server_flagged():
    assert len(run("NET-011", "ip http server\n")) == 1


def test_http_disabled_passes():
    text = "no ip http server\nip http secure-server\n"
    assert run("NET-011", text) == []