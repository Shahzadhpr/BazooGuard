"""Core data models. Pure data, no I/O."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]

    @property
    def label_en(self) -> str:
        return {
            "critical": "CRITICAL",
            "high": "HIGH",
            "medium": "MEDIUM",
            "low": "LOW",
            "info": "INFO",
        }[self.value]

    @property
    def label_fa(self) -> str:
        return {
            "critical": "بحرانی",
            "high": "بالا",
            "medium": "متوسط",
            "low": "کم",
            "info": "اطلاع‌رسانی",
        }[self.value]


class Confidence(Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def factor(self) -> float:
        return {"high": 1.0, "medium": 0.7, "low": 0.4}[self.value]

    @property
    def label_en(self) -> str:
        return {"high": "confirmed", "medium": "likely", "low": "needs review"}[self.value]

    @property
    def label_fa(self) -> str:
        return {"high": "قطعی", "medium": "محتمل", "low": "نیازمند بررسی"}[self.value]


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title_fa: str
    title_en: str
    severity: Severity
    confidence: Confidence
    explanation_fa: str
    fix_fa: str
    explanation_en: str = ""
    fix_en: str = ""
    path: str = ""
    line: int = 0
    evidence: str = ""  # always redacted before it reaches a Finding
    snippets: tuple[tuple[str, str], ...] = ()  # (label, code)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title_fa": self.title_fa,
            "title_en": self.title_en,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "path": self.path,
            "line": self.line,
            "evidence": self.evidence,
            "explanation_fa": self.explanation_fa,
            "fix_fa": self.fix_fa,
            "explanation_en": self.explanation_en,
            "fix_en": self.fix_en,
            "snippets": [{"label": label, "code": code} for label, code in self.snippets],
        }


@dataclass
class ScanResult:
    target: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    skipped_files: int = 0
    live_url: str = ""

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity.rank, -f.confidence.factor, f.rule_id, f.path, f.line),
        )

    def counts(self) -> dict[str, int]:
        result = {s.value: 0 for s in Severity}
        for finding in self.findings:
            result[finding.severity.value] += 1
        return result
