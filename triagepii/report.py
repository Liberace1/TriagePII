"""Render a scan into an analyst worklist: CLI (default), JSON, or Markdown.

All three read finding.value, which the scanner already masked (unless
--unmask). No report re-implements masking, so none can leak.
"""
from __future__ import annotations

import json
from collections import OrderedDict

from triagepii.scorer import FileScore, rank_worklist

_VERDICT_HINT = {
    "CRITICAL": "live credential or high-harm PII exposed",
    "HIGH": "sensitive exposure - remediate",
    "MEDIUM": "review",
    "LOW": "low-harm or benign",
    "INFO": "informational - needs analyst follow-up",
}


def _aggregate(findings):
    """Group a file's findings by (detector, name) for the worklist view."""
    groups = OrderedDict()
    for f in findings:
        key = (f.detector, f.name)
        groups.setdefault(key, []).append(f)
    return groups


def _finding_locator(f) -> str:
    loc = f"line {f.line}" if f.line else ""
    if f.chain:
        loc = f"{loc}, decoded via {f.chain}" if loc else f"decoded via {f.chain}"
    return f" ({loc})" if loc else ""


def render_cli(file_scores: list[FileScore], summary: dict, unmask: bool) -> str:
    ranked = rank_worklist(file_scores)
    lines: list[str] = []
    lines.append(
        f"TriagePII scan: {summary['root']}  "
        f"({summary['total_files']} files, {summary['files_with_findings']} with findings)"
    )
    lines.append("")

    if not ranked:
        lines.append("  No PII or secrets detected. Verdict: LOW (clean).")
        lines.append("")
    for fs in ranked:
        hint = _VERDICT_HINT.get(fs.verdict, "")
        lines.append(f"{fs.verdict:<9} {fs.source}   [score {fs.score}/100 - {hint}]")
        for (detector, name), items in _aggregate(fs.findings).items():
            rep = items[0]
            count = len(items)
            label = f"{count} x {name}" if count > 1 else name
            marker = "[!]" if rep.category == "encrypted" else "[+]"
            lines.append(f"  {marker} {label:<26} {rep.value}{_finding_locator(rep)}")
            lines.append(f"      -> {rep.reason}")
        lines.append("")

    if unmask:
        lines.append("Values shown UNMASKED (--unmask). Handle as sensitive; do not paste into tickets/chat.")
    else:
        lines.append("Values masked by default. Run with --unmask to reveal raw values (for verify/revoke).")
        lines.append("Use --json for SIEM/ticket export, --md for a Markdown report.")
    return "\n".join(lines)


def _finding_dict(f) -> dict:
    return {
        "detector": f.detector,
        "name": f.name,
        "category": f.category,
        "severity": f.severity,
        "score": f.score,
        "value": f.value,
        "masked": f.masked,
        "reason": f.reason,
        "line": f.line,
        "decoded_chain": f.chain or None,
        "decode_depth": f.depth,
    }


def render_json(file_scores: list[FileScore], summary: dict, unmask: bool) -> str:
    ranked = rank_worklist(file_scores)
    payload = {
        "tool": "TriagePII",
        "summary": summary,
        "unmasked": unmask,
        "worklist": [
            {
                "source": fs.source,
                "verdict": fs.verdict,
                "score": fs.score,
                "escalated": fs.escalated,
                "findings": [_finding_dict(f) for f in fs.findings],
            }
            for fs in ranked
        ],
    }
    return json.dumps(payload, indent=2)


def render_md(file_scores: list[FileScore], summary: dict, unmask: bool) -> str:
    ranked = rank_worklist(file_scores)
    out: list[str] = []
    out.append("# TriagePII Exposure Worklist")
    out.append("")
    out.append(
        f"**Scanned:** `{summary['root']}` - {summary['total_files']} files, "
        f"{summary['files_with_findings']} with findings  "
        f"| **Values:** {'UNMASKED' if unmask else 'masked (safe to share)'}"
    )
    out.append("")
    if not ranked:
        out.append("No PII or secrets detected.")
        return "\n".join(out)
    for fs in ranked:
        out.append(f"## {fs.verdict} - `{fs.source}`  (score {fs.score}/100)")
        out.append("")
        out.append("| Finding | Value | Where | Why |")
        out.append("|---|---|---|---|")
        for f in fs.findings:
            where = f"line {f.line}"
            if f.chain:
                where += f", via {f.chain}"
            out.append(f"| {f.name} | `{f.value}` | {where} | {f.reason} |")
        out.append("")
    return "\n".join(out)
