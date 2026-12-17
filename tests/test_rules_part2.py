from netaudit.models import Severity
from netaudit.parser import Config
from netaudit.rules import NOT_PRESENT, RULES, run_rules


def run(rule_id: str, text: str):
    meta = next(m for m in RULES if m.rule_id == rule_id)
    return meta.fn(Config(text, name="R1"))


HARDENED = """hostname R2-GOOD
service timestamps log datetime msec
service password-encryption
no ip source-route
no ip http server
ip http secure-server
no cdp run
aaa new-model
ip ssh version 2
enable secret 9 $9$abc
username admin privilege 15 secret 9 $9$abc
logging host 10.0.0.50
ntp server 10.0.0.1
banner login ^C
Authorized access only
^C
snmp-server community Xk9vQ2mZ RO 10
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 no ip directed-broadcast
interface GigabitEthernet0/1
 shutdown
router bgp 65001
 neighbor 10.0.0.9 remote-as 65002
 neighbor 10.0.0.9 password 7 070C285F4D06
 neighbor 10.0.0.9 prefix-list IN in
line vty 0 4
 access-class 10 in
 exec-timeout 5 0
 transport input ssh
"""


def test_registry_complete():
    ids = {m.rule_id for m in RULES}
    expected = {f"NET-{n:03d}" for n in range(1, 12)} | {"NET-020"}
    expected |= {f"NET-{n:03d}" for n in range(30, 36)} | {f"NET-{n:03d}" for n in range(40, 44)}
    assert expected <= ids


# ---- NET-030 / 031: BGP
def test_bgp_neighbor_without_auth():
    hits = run("NET-030", "router bgp 65001\n neighbor 10.0.0.9 remote-as 65002\n")
    assert len(hits) == 1
    assert "10.0.0.9" in hits[0][1]


def test_bgp_neighbor_with_auth_passes():
    text = "router bgp 65001\n neighbor 10.0.0.9 remote-as 65002\n neighbor 10.0.0.9 password 7 ABC\n"
    assert run("NET-030", text) == []


def test_bgp_neighbor_without_filter():
    hits = run("NET-031", "router bgp 65001\n neighbor 10.0.0.9 remote-as 65002\n")
    assert len(hits) == 1


def test_bgp_neighbor_with_filter_passes():
    text = "router bgp 65001\n neighbor 10.0.0.9 remote-as 65002\n neighbor 10.0.0.9 prefix-list IN in\n"
    assert run("NET-031", text) == []


# ---- NET-032: source route
def test_source_route_missing():
    assert run("NET-032", "hostname R1\n") == [(None, NOT_PRESENT)]


def test_source_route_disabled():
    assert run("NET-032", "no ip source-route\n") == []


# ---- NET-033: directed broadcast
def test_directed_broadcast_flagged():
    assert len(run("NET-033", "interface GigabitEthernet0/0\n ip directed-broadcast\n")) == 1


def test_directed_broadcast_disabled_passes():
    assert run("NET-033", "interface GigabitEthernet0/0\n no ip directed-broadcast\n") == []


# ---- NET-034: CDP
def test_cdp_enabled_by_default():
    assert run("NET-034", "hostname R1\n") == [(None, NOT_PRESENT)]


def test_cdp_disabled():
    assert run("NET-034", "no cdp run\n") == []


# ---- NET-035: unused interfaces
def test_unused_interface_flagged():
    assert len(run("NET-035", "interface GigabitEthernet0/1\n description spare\n")) == 1


def test_shutdown_interface_passes():
    assert run("NET-035", "interface GigabitEthernet0/1\n shutdown\n") == []


def test_addressed_interface_passes():
    assert run("NET-035", "interface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n") == []


def test_loopback_and_subinterface_ignored():
    text = ("interface Loopback0\n description mgmt\n"
            "interface GigabitEthernet0/0.100\n encapsulation dot1Q 100\n")
    assert run("NET-035", text) == []


# ---- NET-040..043: logging / hygiene
def test_syslog_missing():
    assert run("NET-040", "hostname R1\n") == [(None, NOT_PRESENT)]


def test_syslog_present():
    assert run("NET-040", "logging host 10.0.0.50\n") == []
    assert run("NET-040", "logging 10.0.0.50\n") == []


def test_timestamps():
    assert run("NET-041", "hostname R1\n") == [(None, NOT_PRESENT)]
    assert run("NET-041", "service timestamps log datetime msec\n") == []


def test_ntp():
    assert run("NET-042", "hostname R1\n") == [(None, NOT_PRESENT)]
    assert run("NET-042", "ntp server 10.0.0.1\n") == []


def test_banner_multiline_detected():
    assert run("NET-043", "banner login ^C\nAuthorized only\n^C\n") == []


def test_banner_missing():
    assert run("NET-043", "hostname R1\n") == [(None, NOT_PRESENT)]


# ---- engine
def test_engine_sorts_by_severity_and_names_device():
    text = ("hostname R1\nenable password cisco\nsnmp-server community public RO\n"
            "line vty 0 4\n transport input telnet\n")
    findings = run_rules(Config(text, name="R1"))
    severities = [int(f.severity) for f in findings]
    assert severities == sorted(severities, reverse=True)
    assert {"NET-001", "NET-005", "NET-020"} <= {f.rule_id for f in findings}
    assert all(f.device == "R1" for f in findings)
    assert findings[0].severity >= Severity.HIGH


def test_engine_hardened_config_is_clean():
    assert run_rules(Config(HARDENED, name="R2-GOOD")) == []