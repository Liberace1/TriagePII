"""Detection layer: named-pattern regex + Shannon entropy, with validators.

Pure detection only. No masking, no decoding, no I/O. The scanner orchestrates
these with the decode engine and applies masking.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

from triagepii.signatures import Signature

# Categories whose presence hard-escalates a file's verdict to at least HIGH.
ESCALATOR_CATEGORIES = {"secret_live", "pii_gov_id", "pii_financial"}
# Categories that are purely informational and do not add to the exposure score.
INFORMATIONAL_CATEGORIES = {"encrypted"}


@dataclass
class Finding:
    detector: str          # signature id, "entropy", or "encrypted"
    name: str
    category: str
    value: str             # raw when built; scanner replaces with masked form
    score: int
    severity: str          # low / medium / high
    reason: str
    source: str = ""
    line: int = 0
    start: int = 0
    end: int = 0
    chain: str = ""        # decode chain if recovered via decoding, else ""
    depth: int = 0         # decode depth it was recovered at
    mask_strategy: str = "redact"
    masked: bool = False    # True once value holds the masked form


def shannon_entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# ---- validators (keep false positives down) --------------------------------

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


# ---- named-pattern detection -----------------------------------------------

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


# ---- entropy detection + false-positive guards -----------------------------

# Common cryptographic-hash hex lengths (md5/sha1/sha256). These are high
# entropy but are NOT secrets, so the entropy layer must not flag them.
HASH_HEX_LENGTHS = {32, 40, 64, 128}
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def looks_like_hash(token: str) -> bool:
    """A hex string of a known digest length — treat as a benign hash."""
    return len(token) in HASH_HEX_LENGTHS and bool(_HEX_RE.match(token))


def looks_like_uuid(token: str) -> bool:
    return bool(_UUID_RE.match(token))


def is_benign_token(token: str) -> bool:
    """Known high-entropy-but-not-secret shapes: digests and UUIDs.

    This is the main entropy false-positive lever — the class of strings that
    look random but carry no secret, so the entropy layer must skip them.
    """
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
    """Yield (start, end, token) runs long enough to be a secret/encoding.

    '=' is only allowed as trailing base64 padding, never as an internal char,
    so a `key=value` pair splits into two tokens instead of gluing the key onto
    the value (which would otherwise defeat the hash/entropy guards).
    """
    pattern = r"[A-Za-z0-9+/_\-]{%d,}={0,2}" % min_len
    for m in re.finditer(pattern, text):
        yield m.start(), m.end(), m.group(0)


def is_generic_secret(token: str, threshold: float, min_len: int = 16) -> bool:
    """Precision-biased test for an unstructured secret.

    Guards (each cuts a common false-positive class):
      - length floor,
      - not a known-length hex digest (md5/sha1/sha256),
      - at least two character classes (mixed letters/digits/symbols),
      - entropy at/above the threshold.
    """
    if len(token) < min_len:
        return False
    if is_benign_token(token):
        return False
    if _char_classes(token) < 2:
        return False
    return shannon_entropy(token) >= threshold
