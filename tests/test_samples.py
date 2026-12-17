from pathlib import Path

from netaudit.models import score
from netaudit.parser import Config
from netaudit.rules import RULES, run_rules

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def audit(name: str):
    return run_rules(Config.from_file(str(SAMPLES / name)))


def test_insecure_sample_trips_every_rule():
    ids = {f.rule_id for f in audit("R1-insecure.cfg")}
    assert ids == {m.rule_id for m in RULES}


def test_insecure_sample_scores_badly():
    assert score(audit("R1-insecure.cfg")) < 30


def test_hardened_sample_is_clean():
    findings = audit("R2-hardened.cfg")
    assert findings == []
    assert score(findings) == 100


def test_no_secrets_leak_into_findings():
    blob = " ".join(f.evidence for f in audit("R1-insecure.cfg"))
    for secret in ("cisco123", "admin123", "FAKEHASH"):
        assert secret not in blob