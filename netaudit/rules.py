"""Rule definitions.

Each rule is a function taking a Config and returning a list of hits. A hit is
(lineno | None, evidence) or (lineno | None, evidence, severity_override).
Register new rules with the @rule decorator; they run automatically.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable

from .models import Finding, Severity
from .parser import Config

NOT_PRESENT = "(not present in config)"
WEAK_COMMUNITIES = {"public", "private", "community", "cisco", "admin", "snmp", "test", "default"}


@dataclass
class RuleMeta:
    rule_id: str
    severity: Severity
    title: str
    remediation: str
    reference: str
    fn: Callable


RULES: list[RuleMeta] = []


def rule(rule_id, severity, title, remediation, reference=""):
    def deco(fn):
        RULES.append(RuleMeta(rule_id, severity, title, remediation, reference, fn))
        return fn

    return deco


# ---------------------------------------------------------------- management plane
@rule("NET-001", Severity.HIGH, "Telnet allowed on VTY lines",
      "Under each 'line vty', set 'transport input ssh'.",
      "CIS Cisco IOS Benchmark: management plane / VTY hardening")
def vty_telnet(cfg: Config):
    hits = []
    for vty in cfg.find(r"line vty"):
        found = vty.child_matches(r"transport input (.*)")
        if not found:
            hits.append((vty.lineno, f"{vty.text}: 'transport input' not set (defaults may allow telnet)", Severity.MEDIUM))
            continue
        for child, m in found:
            allowed = m.group(1).split()
            if "telnet" in allowed or "all" in allowed:
                hits.append((child.lineno, f"{vty.text}: {child.text}"))
    return hits


@rule("NET-002", Severity.MEDIUM, "VTY lines have no access-class restriction",
      "Apply an ACL limiting management sources: 'access-class <ACL> in' under 'line vty'.",
      "CIS Cisco IOS Benchmark: restrict VTY access")
def vty_acl(cfg: Config):
    return [(v.lineno, f"{v.text}: no 'access-class' configured")
            for v in cfg.find(r"line vty") if not v.has_child(r"access-class ")]


@rule("NET-003", Severity.MEDIUM, "Missing or disabled idle timeout on management lines",
      "Set 'exec-timeout 5 0' (or similar) on console and VTY lines.",
      "CIS Cisco IOS Benchmark: session timeouts")
def exec_timeout(cfg: Config):
    hits = []
    for line in cfg.find(r"line (vty|con)"):
        found = line.child_matches(r"exec-timeout (\d+) (\d+)")
        if not found:
            hits.append((line.lineno, f"{line.text}: no 'exec-timeout' set"))
        elif any(m.group(1) == "0" and m.group(2) == "0" for _, m in found):
            hits.append((found[0][0].lineno, f"{line.text}: exec-timeout 0 0 (sessions never expire)"))
    return hits


@rule("NET-004", Severity.MEDIUM, "SSH version 2 not enforced",
      "Configure 'ip ssh version 2' (and generate RSA keys >= 2048 bits).",
      "CIS Cisco IOS Benchmark: SSH hardening")
def ssh_v2(cfg: Config):
    return [] if cfg.has(r"ip ssh version 2") else [(None, NOT_PRESENT)]


@rule("NET-005", Severity.HIGH, "Cleartext 'enable password' in use",
      "Remove 'enable password' and use 'enable secret' with a type 8/9 hash.",
      "CIS Cisco IOS Benchmark: privileged EXEC authentication")
def enable_password(cfg: Config):
        return [(b.lineno, "enable password <redacted>") for b in cfg.find(r"enable password ")]


@rule("NET-006", Severity.HIGH, "No 'enable secret' configured",
      "Set 'enable secret 9 <hash>' or rely on AAA with strong local fallback.",
      "CIS Cisco IOS Benchmark: privileged EXEC authentication")
def no_enable_secret(cfg: Config):
    return [] if cfg.has(r"enable (secret|algorithm-type)") else [(None, NOT_PRESENT)]


@rule("NET-007", Severity.LOW, "Weak password hash type (enable/user secret type 5)",
      "Migrate to 'secret 9' (scrypt) or 'secret 8' (PBKDF2).",
      "Cisco password type guidance")
def weak_secret_type(cfg: Config):
    return [(b.lineno, b.text.split("$")[0] + "<hash>")
            for b in cfg.find(r"(enable secret|username \S+ .*secret) 5 ")]


@rule("NET-008", Severity.HIGH, "Local user with reversible/cleartext password",
      "Use 'username <name> privilege <n> secret 9 <hash>' instead of 'password'.",
      "CIS Cisco IOS Benchmark: local user accounts")
def user_password(cfg: Config):
    return [(b.lineno, f"username {b.text.split()[1]} ... password <redacted>")
            for b in cfg.find(r"username \S+ .*\bpassword ")]


@rule("NET-009", Severity.LOW, "'service password-encryption' not enabled",
      "Enable 'service password-encryption' to avoid plaintext secrets in the config file.",
      "CIS Cisco IOS Benchmark: password encryption")
def pw_encryption(cfg: Config):
    return [] if cfg.has(r"service password-encryption") else [(None, NOT_PRESENT)]


@rule("NET-010", Severity.LOW, "AAA not enabled",
      "Enable 'aaa new-model' and centralise authentication (TACACS+/RADIUS) with local fallback.",
      "CIS Cisco IOS Benchmark: AAA")
def aaa(cfg: Config):
    return [] if cfg.has(r"aaa new-model") else [(None, NOT_PRESENT)]


@rule("NET-011", Severity.MEDIUM, "HTTP (cleartext) management server enabled",
      "Disable with 'no ip http server'; use 'ip http secure-server' only if needed.",
      "CIS Cisco IOS Benchmark: disable HTTP server")
def http_server(cfg: Config):
    return [(b.lineno, b.text) for b in cfg.find(r"ip http server")]


# ---------------------------------------------------------------- SNMP
@rule("NET-020", Severity.HIGH, "Weak, default or read-write SNMP community",
      "Prefer SNMPv3 (authPriv). If v2c is unavoidable use long random strings, RO only, with an ACL.",
      "CIS Cisco IOS Benchmark: SNMP hardening")
def snmp_community(cfg: Config):
    hits = []
    for b in cfg.find(r"snmp-server community "):
        m = re.match(r"snmp-server community (\S+) (?:view \S+ )?(RO|RW|ro|rw)\b(.*)", b.text)
        if not m:
            continue
        name, mode, rest = m.group(1), m.group(2).upper(), m.group(3).strip()
        masked = name[0] + "*" * (len(name) - 1)
        if name.lower() in WEAK_COMMUNITIES:
            hits.append((b.lineno, f"community '{name}' ({mode}) is a well-known default", Severity.HIGH))
        elif mode == "RW":
            hits.append((b.lineno, f"community '{masked}' grants read-write access", Severity.HIGH))
        elif not rest:
            hits.append((b.lineno, f"community '{masked}' ({mode}) has no ACL restricting sources", Severity.MEDIUM))
    return hits


# ---------------------------------------------------------------- control / data plane
@rule("NET-030", Severity.HIGH, "BGP neighbor without authentication",
      "Add 'neighbor <ip> password <key>' (or TCP-AO where supported).",
      "MANRS / NIST SP 800-54 BGP security guidance")
def bgp_auth(cfg: Config):
    hits = []
    for bgp in cfg.find(r"router bgp "):
        remote = bgp.child_matches(r"neighbor (\S+) remote-as ")
        neighbors = {m.group(1) for _, m in remote}
        authed = {m.group(1) for _, m in bgp.child_matches(r"neighbor (\S+) (password|ao) ")}
        for n in sorted(neighbors - authed):
            line = next(c.lineno for c, m in remote if m.group(1) == n)
            hits.append((line, f"{bgp.text}: neighbor {n} has no password/TCP-AO"))
    return hits


@rule("NET-031", Severity.HIGH, "BGP neighbor without inbound route filtering",
      "Apply 'neighbor <ip> prefix-list <name> in' or 'route-map <name> in' to every eBGP peer.",
      "MANRS: prefix filtering / NIST SP 800-54")
def bgp_filter(cfg: Config):
    hits = []
    for bgp in cfg.find(r"router bgp "):
        remote = bgp.child_matches(r"neighbor (\S+) remote-as ")
        neighbors = {m.group(1) for _, m in remote}
        filtered = {m.group(1) for _, m in bgp.child_matches(
            r"neighbor (\S+) (?:prefix-list|route-map|filter-list) \S+ in")}
        for n in sorted(neighbors - filtered):
            line = next(c.lineno for c, m in remote if m.group(1) == n)
            hits.append((line, f"{bgp.text}: neighbor {n} has no inbound prefix-list/route-map/filter-list"))
    return hits


@rule("NET-032", Severity.LOW, "IP source routing not disabled",
      "Configure 'no ip source-route'.",
      "CIS Cisco IOS Benchmark: disable source routing")
def source_route(cfg: Config):
    return [] if cfg.has(r"no ip source-route") else [(None, NOT_PRESENT)]


@rule("NET-033", Severity.MEDIUM, "ip directed-broadcast enabled on interface",
      "Configure 'no ip directed-broadcast' on every interface.",
      "CIS Cisco IOS Benchmark: directed broadcast")
def directed_broadcast(cfg: Config):
    hits = []
    for itf in cfg.find(r"interface "):
        for c, _ in itf.child_matches(r"ip directed-broadcast"):
            hits.append((c.lineno, f"{itf.text}: {c.text}"))
    return hits


@rule("NET-034", Severity.LOW, "CDP enabled globally",
      "Disable with 'no cdp run' (or per-interface on untrusted links).",
      "CIS Cisco IOS Benchmark: disable CDP where not needed")
def cdp(cfg: Config):
    return [] if cfg.has(r"no cdp run") else [(None, NOT_PRESENT)]


@rule("NET-035", Severity.LOW, "Unused physical interface left administratively up",
      "Apply 'shutdown' to unused ports (and move them to a black-hole VLAN if switched).",
      "CIS Cisco IOS Benchmark: disable unused interfaces")
def unused_interfaces(cfg: Config):
    hits = []
    for itf in cfg.find(r"interface (?!Loopback|Tunnel|Vlan|Null|Port-channel)\S*(Ethernet|Serial)\S*$"):
        if "." in itf.text.split()[-1]:
            continue  # sub-interface
        used = (itf.has_child(r"ip address \d") or itf.has_child(r"shutdown$")
                or itf.has_child(r"switchport") or itf.has_child(r"channel-group")
                or itf.has_child(r"ipv6 address"))
        if not used:
            hits.append((itf.lineno, f"{itf.text}: no IP, not shut down"))
    return hits


# ---------------------------------------------------------------- logging / hygiene
@rule("NET-040", Severity.MEDIUM, "No remote syslog destination",
      "Configure 'logging host <ip>' so events survive device compromise or reboot.",
      "CIS Cisco IOS Benchmark: logging")
def syslog(cfg: Config):
    ok = cfg.has(r"logging (host )?\d+\.\d+\.\d+\.\d+") or cfg.has(r"logging host ")
    return [] if ok else [(None, NOT_PRESENT)]


@rule("NET-041", Severity.LOW, "Log timestamps not configured",
      "Add 'service timestamps log datetime msec' (plus 'show-timezone').",
      "CIS Cisco IOS Benchmark: logging")
def timestamps(cfg: Config):
    return [] if cfg.has(r"service timestamps log datetime") else [(None, NOT_PRESENT)]


@rule("NET-042", Severity.LOW, "No NTP server configured",
      "Configure at least two 'ntp server' entries (ideally authenticated).",
      "CIS Cisco IOS Benchmark: time synchronisation")
def ntp(cfg: Config):
    return [] if cfg.has(r"ntp server ") else [(None, NOT_PRESENT)]


@rule("NET-043", Severity.INFO, "No login banner",
      "Add 'banner login' with an authorised-use-only legal notice.",
      "CIS Cisco IOS Benchmark: banners")
def banner(cfg: Config):
    return [] if cfg.has(r"banner (login|motd|exec) ") else [(None, NOT_PRESENT)]


# ---------------------------------------------------------------- engine
def run_rules(cfg: Config) -> list[Finding]:
    """Run every registered rule against a config and return sorted findings."""
    findings: list[Finding] = []
    for meta in RULES:
        for hit in meta.fn(cfg):
            lineno, evidence = hit[0], hit[1]
            sev = hit[2] if len(hit) > 2 else meta.severity
            findings.append(Finding(meta.rule_id, sev, meta.title, cfg.name, lineno,
                                    evidence, meta.remediation, meta.reference))
    findings.sort(key=lambda f: (-int(f.severity), f.rule_id, f.line or 0))
    return findings