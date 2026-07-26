"""Named-pattern regex + Shannon entropy detection, with validators."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

from triagepii.signatures import Signature

ESCALATOR_CATEGORIES = {"secret_live", "pii_gov_id", "pii_financial"}
INFORMATIONAL_CATEGORIES = {"encrypted"}


@dataclass
class Finding:
    detector: str
    name: str
    category: str
    value: str          # raw when built; the scanner replaces it with the masked form
    score: int
    severity: str
    reason: str
    source: str = ""
    line: int = 0
    start: int = 0
    end: int = 0
    chain: str = ""     # decode chain if recovered via decoding
    depth: int = 0
    mask_strategy: str = "redact"
    masked: bool = False


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def validate_luhn(value: str) -> bool:
    digits = [int(c) for c in value if c.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def validate_ssn(value: str) -> bool:
    m = re.fullmatch(r"(\d{3})-(\d{2})-(\d{4})", value)
    if not m:
        return False
    area, group, serial = m.group(1), m.group(2), m.group(3)
    if area in ("000", "666") or area[0] == "9":
        return False
    if group == "00" or serial == "0000":
        return False
    return True


VALIDATORS = {"luhn": validate_luhn, "ssn": validate_ssn}


def find_named(text: str, signatures: list[Signature], source: str = "", line: int = 0) -> list[Finding]:
    findings: list[Finding] = []
    for sig in signatures:
        for m in sig.pattern.finditer(text):
            value = m.group(0)
            if sig.validator:
                validator = VALIDATORS.get(sig.validator)
                if validator and not validator(value):
                    continue
            findings.append(Finding(
                detector=sig.id,
                name=sig.name,
                category=sig.category,
                value=value,
                score=sig.score,
                severity=sig.severity,
                reason=sig.reason,
                source=source,
                line=line,
                start=m.start(),
                end=m.end(),
                mask_strategy=sig.mask,
            ))
    return findings


HASH_HEX_LENGTHS = {32, 40, 64, 128}  # md5 / sha1 / sha256 / sha512
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def looks_like_hash(token: str) -> bool:
    return len(token) in HASH_HEX_LENGTHS and bool(_HEX_RE.match(token))


def looks_like_uuid(token: str) -> bool:
    return bool(_UUID_RE.match(token))


def is_benign_token(token: str) -> bool:
    """Hashes and UUIDs look random but are not secrets, so the entropy layer skips them."""
    return looks_like_hash(token) or looks_like_uuid(token)


def _char_classes(token: str) -> int:
    classes = 0
    if any(c.islower() for c in token):
        classes += 1
    if any(c.isupper() for c in token):
        classes += 1
    if any(c.isdigit() for c in token):
        classes += 1
    if any(c in "+/=_-" for c in token):
        classes += 1
    return classes


def entropy_candidates(text: str, min_len: int = 16):
    # '=' is only trailing base64 padding, so a key=value pair splits into two tokens.
    pattern = r"[A-Za-z0-9+/_\-]{%d,}={0,2}" % min_len
    for m in re.finditer(pattern, text):
        yield m.start(), m.end(), m.group(0)


def is_generic_secret(token: str, threshold: float, min_len: int = 16) -> bool:
    """Precision-biased test for an unstructured secret (length, not-a-digest, mixed classes, entropy)."""
    if len(token) < min_len:
        return False
    if is_benign_token(token):
        return False
    if _char_classes(token) < 2:
        return False
    return shannon_entropy(token) >= threshold
