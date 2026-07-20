"""Transparent, weighted exposure scoring.

Score is the sum of each finding's weighted contribution (informational
findings excluded). A live credential or government-ID/financial hit is a hard
escalator that floors the file at HIGH, mirroring the KEV escalator used across
the Triage portfolio.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from triagepii.detectors import (
    ESCALATOR_CATEGORIES,
    INFORMATIONAL_CATEGORIES,
    Finding,
)

_HIGH_FLOOR = 50


@dataclass
class FileScore:
    source: str
    verdict: str
    score: int
    escalated: bool
    findings: list[Finding] = field(default_factory=list)


def band(score: int, has_findings: bool, has_informational: bool) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    # score 0: distinguish "clean" from "only an encrypted-blob flag"
    if has_informational and not has_findings:
        return "INFO"
    return "LOW"


def score_file(source: str, findings: list[Finding]) -> FileScore:
    scoring = [f for f in findings if f.category not in INFORMATIONAL_CATEGORIES]
    informational = [f for f in findings if f.category in INFORMATIONAL_CATEGORIES]

    total = min(sum(f.score for f in scoring), 100)
    escalated = any(f.category in ESCALATOR_CATEGORIES for f in scoring)
    if escalated and total < _HIGH_FLOOR:
        total = _HIGH_FLOOR

    verdict = band(total, has_findings=bool(scoring), has_informational=bool(informational))
    ordered = sorted(findings, key=lambda f: f.score, reverse=True)
    return FileScore(source=source, verdict=verdict, score=total, escalated=escalated, findings=ordered)


_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def rank_worklist(file_scores: list[FileScore]) -> list[FileScore]:
    return sorted(
        file_scores,
        key=lambda fs: (_RANK.get(fs.verdict, 0), fs.score),
        reverse=True,
    )
