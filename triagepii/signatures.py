"""Load named PII/secret signatures from data/signatures.json."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

_DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "signatures.json"


@dataclass
class Signature:
    id: str
    name: str
    category: str
    regex: str
    severity: str
    score: int
    reason: str
    mask: str
    validator: str | None
    pattern: re.Pattern


def load_signatures(path: str | Path | None = None) -> list[Signature]:
    path = Path(path) if path else _DEFAULT_PATH
    data = json.loads(path.read_text(encoding="utf-8"))
    signatures: list[Signature] = []
    for item in data["signatures"]:
        flags = re.IGNORECASE if item.get("ignorecase") else 0
        signatures.append(Signature(
            id=item["id"],
            name=item["name"],
            category=item["category"],
            regex=item["regex"],
            severity=item["severity"],
            score=int(item["score"]),
            reason=item["reason"],
            mask=item.get("mask", "redact"),
            validator=item.get("validator"),
            pattern=re.compile(item["regex"], flags),
        ))
    return signatures
