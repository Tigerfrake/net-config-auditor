# netaudit

![CI](https://github.com/Tigerfrake/net-config-auditor/actions/workflows/ci.yml/badge.svg)

![netaudit demo](docs/demo.png)

A static security and hygiene auditor for Cisco IOS-style network device configurations.
Point it at a folder of configs and get a scored, prioritised report of weaknesses, each
with the offending line and the exact fix.

Zero dependencies. Python 3.10+.

## Why

Manual config reviews don't scale and miss things. Most networks drift from their
hardening baseline over time. `netaudit` encodes common hardening guidance as testable
rules so reviews are fast, repeatable and automatable (it returns a CI-friendly exit code).

## Install

```bash
git clone https://github.com/Tigerfrake/net-config-auditor.git
cd net-config-auditor
python3 -m venv .venv && source .venv/bin/activate
python3 -m pip install -e ".[dev,live]"
```

## Usage

```bash
netaudit samples/                          # audit every .cfg/.conf/.txt in a folder
netaudit router1.cfg router2.cfg           # audit specific files
netaudit samples/ --min-severity high      # only show HIGH and above
netaudit samples/ -f md -o report.md       # Markdown report
netaudit samples/ -f json                  # machine-readable output
netaudit samples/ --fail-on none           # never fail the build
```

**Exit codes:** `0` clean (nothing at or above `--fail-on`, default `high`), `1` findings
at or above the threshold, `2` usage error.

## Live collection (optional)

`netaudit-collect` pulls running configs straight from devices over SSH, then optionally
audits them. It is read-only: the only command it ever sends is `show running-config`.

```bash
cp inventory.example.csv inventory.csv      # edit with your lab devices
export NETAUDIT_PASSWORD='...'              # or leave unset to be prompted
netaudit-collect inventory.csv --audit      # collect, then audit what was collected
netaudit-collect inventory.csv -o configs/  # collect only
```

- The password is read from `NETAUDIT_PASSWORD` or a hidden prompt, never from a
  command-line argument.
- Collected configs are saved owner-readable only (`chmod 600`) in `configs/`, which is
  git-ignored.
- One unreachable device never stops the others; the exit code is non-zero if any failed.
- Use `--enable` if your account needs enable mode to view the full config.

## Example

```
=== R1-insecure  score 0/100  high:8  medium:7  low:8  info:1
  [HIGH]     NET-001  Telnet allowed on VTY lines  (line 43)
             evidence: line vty 0 4: transport input telnet ssh
             fix:      Under each 'line vty', set 'transport input ssh'.
  [HIGH]     NET-005  Cleartext 'enable password' in use  (line 10)
             evidence: enable password <redacted>
             fix:      Remove 'enable password' and use 'enable secret' with a type 8/9 hash.
...
=== R2-hardened  score 100/100
```

Each device gets a score out of 100. Points are deducted per finding by severity
(critical 25, high 15, medium 8, low 3, info 0).

## Rules

| ID | Severity | Checks |
|---|---|---|
| NET-001 | High | Telnet allowed on VTY lines |
| NET-002 | Medium | VTY lines without an access-class |
| NET-003 | Medium | Missing or disabled idle timeout (`exec-timeout 0 0`) |
| NET-004 | Medium | SSH version 2 not enforced |
| NET-005 | High | Cleartext `enable password` |
| NET-006 | High | No `enable secret` |
| NET-007 | Low | Weak secret hash type (type 5) |
| NET-008 | High | Local users with cleartext/reversible passwords |
| NET-009 | Low | `service password-encryption` off |
| NET-010 | Low | AAA not enabled |
| NET-011 | Medium | HTTP management server enabled |
| NET-020 | High/Med | Default or read-write SNMP communities; RO without ACL |
| NET-030 | High | BGP neighbor without authentication |
| NET-031 | High | BGP neighbor without inbound prefix filtering |
| NET-032 | Low | IP source routing not disabled |
| NET-033 | Medium | `ip directed-broadcast` enabled |
| NET-034 | Low | CDP enabled globally |
| NET-035 | Low | Unused physical interface left up |
| NET-040 | Medium | No remote syslog |
| NET-041 | Low | No log timestamps |
| NET-042 | Low | No NTP server |
| NET-043 | Info | No login banner |

Secrets are never copied into reports: passwords are redacted and SNMP community
strings are masked.

## Adding a rule

Rules are small functions registered with a decorator in `netaudit/rules.py`:

```python
@rule("NET-099", Severity.MEDIUM, "Example check",
      "How to fix it.", "Reference")
def my_check(cfg: Config):
    return [] if cfg.has(r"some command") else [(None, NOT_PRESENT)]
```

Add a matching weakness to `samples/R1-insecure.cfg` (a test enforces that every rule
fires on it) and a unit test in `tests/`.

## Development

```bash
python3 -m pytest -v
```

## Limitations

- Cisco IOS-style syntax only (Junos, NX-OS, Huawei VRP and others are on the roadmap).
- Static analysis of the config text: it cannot see runtime state or verify that an
  ACL referenced by a rule actually contains sensible entries.
- Rules reflect common hardening guidance, not a certified compliance benchmark.
  Review findings in the context of your own security policy.
- The live collector uses Netmiko's default SSH behaviour, which does not verify host
  keys. Use it on networks you trust, and review host-key handling before production use.

## Roadmap

- [x] Live collector (pull running configs over SSH with Netmiko)
- [ ] Junos and NX-OS parsers
- [ ] SARIF output for code-scanning dashboards
- [ ] Per-rule enable/disable and custom severity via a config file

## Responsible use

Only collect and audit configs from devices you are authorised to access. Never commit
real device configs to a public repository; the samples here use fake hashes and
documentation-range IP addresses.

## License

MIT