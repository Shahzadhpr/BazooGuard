"""Deterministic 0–100 scoring. Repeated findings of one rule cost less."""

from __future__ import annotations

from collections import defaultdict

from .models import Finding, Severity

_DEDUCTION = {
    Severity.CRITICAL: 35.0,
    Severity.HIGH: 20.0,
    Severity.MEDIUM: 8.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}


def score(findings: list[Finding]) -> int:
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        by_rule[finding.rule_id].append(finding)
    penalty = 0.0
    for group in by_rule.values():
        group.sort(key=lambda f: -f.confidence.factor)
        for index, finding in enumerate(group):
            weight = 1.0 if index == 0 else 0.25
            penalty += _DEDUCTION[finding.severity] * finding.confidence.factor * weight
    return max(0, min(100, round(100 - penalty)))


def grade(value: int) -> str:
    if value >= 90:
        return "A"
    if value >= 75:
        return "B"
    if value >= 55:
        return "C"
    if value >= 35:
        return "D"
    return "F"
