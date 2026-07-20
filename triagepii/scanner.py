"""Orchestrator: walk files, run detectors + decode engine, mask, score.

Masking is applied here as findings are finalized (the detector level), before
any report ever sees them, so masked means masked in every output.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from triagepii.decode import decode_token, looks_encrypted, url_decode
from triagepii.detectors import (
    Finding,
    entropy_candidates,
    find_named,
    is_benign_token,
    is_generic_secret,
    shannon_entropy,
)
from triagepii.mask import mask_finding
from triagepii.scorer import FileScore, score_file
from triagepii.signatures import Signature, load_signatures

_MAX_FILE_BYTES = 10 * 1024 * 1024
_SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", "node_modules", ".idea"}
_DECODE_BONUS_PER_DEPTH = 10
_DECODE_BONUS_CAP = 25


@dataclass
class ScanConfig:
    mask: bool = True
    entropy_threshold: float = 4.0
    entropy_min_length: int = 16
    decode_depth: int = 3


def _overlaps(a_start: int, a_end: int, spans: list[tuple[int, int]]) -> bool:
    return any(not (a_end <= s or a_start >= e) for s, e in spans)


def _make_entropy_finding(token: str, source: str, line: int, start: int, end: int) -> Finding:
    ent = shannon_entropy(token)
    return Finding(
        detector="entropy",
        name="High-entropy secret",
        category="secret_generic",
        value=token,
        score=20,
        severity="medium",
        reason=f"High-entropy string ({ent:.2f} bits/char) matching no known pattern; likely a generic secret.",
        source=source,
        line=line,
        start=start,
        end=end,
        mask_strategy="redact",
    )


def _make_encrypted_finding(token: str, source: str, line: int, start: int, end: int) -> Finding:
    return Finding(
        detector="encrypted",
        name="Encrypted blob",
        category="encrypted",
        value=token,
        score=0,
        severity="low",
        reason="High-entropy blob decodes to non-printable bytes; looks encrypted - key required (not decrypted).",
        source=source,
        line=line,
        start=start,
        end=end,
        mask_strategy="encrypted",
    )


def _tag_decoded(finding: Finding, chain: str, depth: int, source: str, line: int) -> Finding:
    finding.chain = chain
    finding.depth = depth
    finding.source = source
    finding.line = line
    finding.reason += f" (recovered after decoding: {chain})"
    finding.score += min(_DECODE_BONUS_PER_DEPTH * depth, _DECODE_BONUS_CAP)
    return finding


def _scan_decoded_layer(layer, signatures, cfg) -> list[Finding]:
    found = list(find_named(layer.text, signatures))
    # entropy on decoded text only for trusted (non-brute) layers
    if not layer.brute:
        named_spans = [(f.start, f.end) for f in found]
        for s, e, tok in entropy_candidates(layer.text, cfg.entropy_min_length):
            if _overlaps(s, e, named_spans):
                continue
            if is_generic_secret(tok, cfg.entropy_threshold, cfg.entropy_min_length):
                found.append(_make_entropy_finding(tok, "", 0, s, e))
    return found


def scan_text(text: str, source: str, signatures: list[Signature], cfg: ScanConfig) -> list[Finding]:
    findings: list[Finding] = []

    for lineno, line in enumerate(text.splitlines(), start=1):
        line_findings: list[Finding] = []

        named = find_named(line, signatures, source, lineno)
        line_findings.extend(named)
        named_spans = [(f.start, f.end) for f in named]

        for start, end, token in entropy_candidates(line, cfg.entropy_min_length):
            if _overlaps(start, end, named_spans):
                continue
            if is_benign_token(token):
                continue  # md5/sha/uuid: high entropy but not a secret

            decoded_findings: list[Finding] = []
            for layer in decode_token(token, cfg.decode_depth):
                for f in _scan_decoded_layer(layer, signatures, cfg):
                    decoded_findings.append(_tag_decoded(f, layer.chain, layer.depth, source, lineno))

            if decoded_findings:
                line_findings.extend(decoded_findings)
                continue
            if looks_encrypted(token, cfg.entropy_threshold):
                line_findings.append(_make_encrypted_finding(token, source, lineno, start, end))
                continue
            if is_generic_secret(token, cfg.entropy_threshold, cfg.entropy_min_length):
                line_findings.append(_make_entropy_finding(token, source, lineno, start, end))

        # URL-decode the whole line (percent-encoding isn't a single token)
        decoded_line = url_decode(line)
        if decoded_line:
            for f in find_named(decoded_line, signatures, source, lineno):
                line_findings.append(_tag_decoded(f, "url", 1, source, lineno))

        findings.extend(_dedupe_line(line_findings))

    return _finalize(findings, cfg.mask)


def _dedupe_line(line_findings: list[Finding]) -> list[Finding]:
    """Drop findings whose span overlaps a higher-scoring finding on the line,
    and collapse exact duplicate (detector, value) pairs."""
    ordered = sorted(line_findings, key=lambda f: f.score, reverse=True)
    kept: list[Finding] = []
    seen_keys: set[tuple] = set()
    for f in ordered:
        key = (f.detector, f.value, f.chain)
        if key in seen_keys:
            continue
        if f.start or f.end:  # only span-dedupe raw-line matches
            if any(k.start or k.end for k in kept) and _overlaps(f.start, f.end, [(k.start, k.end) for k in kept if k.start or k.end]):
                continue
        seen_keys.add(key)
        kept.append(f)
    return kept


def _finalize(findings: list[Finding], mask: bool) -> list[Finding]:
    if not mask:
        return findings
    for f in findings:
        f.value = mask_finding(f)
        f.masked = True
    return findings


def _iter_files(path: str):
    if os.path.isfile(path):
        yield path
        return
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        for name in sorted(files):
            yield os.path.join(root, name)


def _read_text(path: str) -> str | None:
    try:
        if os.path.getsize(path) > _MAX_FILE_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def scan_path(path: str, cfg: ScanConfig, signatures: list[Signature] | None = None):
    """Scan a file or directory. Returns (list[FileScore], summary dict)."""
    signatures = signatures or load_signatures()
    file_scores: list[FileScore] = []
    total_files = 0

    for filepath in _iter_files(path):
        text = _read_text(filepath)
        if text is None:
            continue
        total_files += 1
        findings = scan_text(text, filepath, signatures, cfg)
        if findings:
            file_scores.append(score_file(filepath, findings))

    summary = {
        "root": path,
        "total_files": total_files,
        "files_with_findings": len(file_scores),
    }
    return file_scores, summary
