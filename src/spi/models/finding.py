"""Finding model — a single risk/audit finding."""

from __future__ import annotations

from dataclasses import dataclass, field

from spi.config import Confidence, Severity


@dataclass
class Finding:
    """A risk or audit finding produced by the rule engine.

    Severity and confidence are distinct:
    - **severity**: potential impact if the issue is real.
    - **confidence**: how sure we are that the finding is accurate given
      available evidence.
    """

    finding_id: str
    rule_id: str
    severity: Severity
    title: str
    description: str
    evidence: list[str] = field(default_factory=list)
    affected_endpoints: list[str] = field(default_factory=list)  # endpoint_ids
    confidence: Confidence = Confidence.MEDIUM
    limitations: list[str] = field(default_factory=list)
    recommendation: str = ""

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "affected_endpoints": self.affected_endpoints,
            "confidence": self.confidence.value,
            "limitations": self.limitations,
            "recommendation": self.recommendation,
        }

    @classmethod
    def from_dict(cls, data: dict) -> Finding:
        return cls(
            finding_id=data["finding_id"],
            rule_id=data["rule_id"],
            severity=Severity(data["severity"]),
            title=data["title"],
            description=data["description"],
            evidence=data.get("evidence", []),
            affected_endpoints=data.get("affected_endpoints", []),
            confidence=Confidence(data.get("confidence", "MEDIUM")),
            limitations=data.get("limitations", []),
            recommendation=data.get("recommendation", ""),
        )
