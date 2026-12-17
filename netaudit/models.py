from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import IntEnum
from typing import Optional


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.upper()]
        except KeyError:
            raise ValueError(
                f"Unknown severity '{value}'. Choose from: "
                + ", ".join(s.name.lower() for s in cls)
            )


# Points deducted from a device's 100-point score, per finding.
SEVERITY_WEIGHT = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    title: str
    device: str
    line: Optional[int]
    evidence: str
    remediation: str
    reference: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


def score(findings: list[Finding]) -> int:
    return max(0, 100 - sum(SEVERITY_WEIGHT[f.severity] for f in findings))