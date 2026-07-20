"""Detector-level masking.

A masked finding must be masked EVERYWHERE (CLI, JSON, MD). The scanner calls
mask_finding() as each finding is built, so no report layer ever sees a raw
value unless --unmask is set. This is the safe-by-default guarantee: the report
must never become a second leak.
"""
from __future__ import annotations

from triagepii.detectors import Finding

BULLET = "•"  # • ; CLI reconfigures stdout to UTF-8. Falls back gracefully.


def _mask_last4(value: str) -> str:
    """Reveal the last 4 alphanumerics, keep separators, bullet the rest."""
    alnum_positions = [i for i, c in enumerate(value) if c.isalnum()]
    keep = set(alnum_positions[-4:])
    return "".join(
        c if (not c.isalnum() or i in keep) else BULLET
        for i, c in enumerate(value)
    )


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    if not domain:
        return _mask_redact(value)
    dom_name, _, tld = domain.rpartition(".")
    lo = (local[0] + BULLET * 3) if local else BULLET * 3
    if dom_name:
        do = dom_name[0] + BULLET * 3
        return f"{lo}@{do}.{tld}" if tld else f"{lo}@{do}"
    return f"{lo}@{BULLET * 3}.{tld}" if tld else f"{lo}@{BULLET * 3}"


def _mask_keyid(value: str) -> str:
    """Reveal an identifying prefix + last 4, bullet the secret middle."""
    underscore = value.find("_")
    if 0 < underscore <= 10:
        # cover prefixes like ghp_ and sk_live_ (last underscore in the head)
        head_end = value.rfind("_", 0, 12) + 1
        prefix = value[:head_end]
    else:
        prefix = value[:4]
    last4 = value[-4:]
    return f"{prefix}{BULLET * 8}{last4}"


def _mask_prefix(value: str) -> str:
    return f"{value[:4]}{BULLET * 6}[redacted]"


def _mask_redact(value: str) -> str:
    return f"[redacted len={len(value)}]"


def _mask_encrypted(value: str) -> str:
    return f"[encrypted blob len={len(value)}]"


_STRATEGIES = {
    "last4": _mask_last4,
    "email": _mask_email,
    "keyid": _mask_keyid,
    "prefix": _mask_prefix,
    "redact": _mask_redact,
    "encrypted": _mask_encrypted,
}


def mask_value(value: str, strategy: str) -> str:
    return _STRATEGIES.get(strategy, _mask_redact)(value)


def mask_finding(finding: Finding) -> str:
    """Return the masked display value for a finding (does not mutate it)."""
    if finding.category == "encrypted":
        return _mask_encrypted(finding.value)
    return mask_value(finding.value, finding.mask_strategy)
