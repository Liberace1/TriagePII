"""TriagePII command line.

    python -m triagepii scan samples/
    python -m triagepii scan samples/ --unmask
    python -m triagepii scan file.log --json
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from triagepii import report
from triagepii.scanner import ScanConfig, scan_path
from triagepii.signatures import load_signatures

_DEFAULT_CONFIG = Path(__file__).resolve().parent.parent / "config.yaml"


def _load_config(path: Path) -> dict:
    defaults = {
        "mask_findings": True,
        "entropy_threshold": 4.0,
        "entropy_min_length": 16,
        "decode_depth": 3,
    }
    if not path.exists():
        return defaults
    try:
        import yaml
        loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        defaults.update({k: v for k, v in loaded.items() if v is not None})
    except Exception as exc:  # noqa: BLE001 - config must never crash the scan
        print(f"TriagePII: warning - could not read {path} ({exc}); using defaults.", file=sys.stderr)
    return defaults


def _reconfigure_stdout() -> None:
    # Emit UTF-8 so the bullet mask char renders on Windows consoles too.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:
            pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="triagepii",
        description="Offline, zero-execution PII/secret triage. Masked by default.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory.")
    scan.add_argument("path", help="File or directory to scan.")
    scan.add_argument("--config", default=str(_DEFAULT_CONFIG), help="Path to config.yaml.")

    mask_group = scan.add_mutually_exclusive_group()
    mask_group.add_argument("--unmask", action="store_true", help="Reveal raw values (overrides config).")
    mask_group.add_argument("--mask", action="store_true", help="Force masking (overrides config).")

    out_group = scan.add_mutually_exclusive_group()
    out_group.add_argument("--json", action="store_true", help="Emit JSON.")
    out_group.add_argument("--md", action="store_true", help="Emit a Markdown report.")

    scan.add_argument("--entropy-threshold", type=float, default=None, help="Override entropy threshold (bits/char).")
    scan.add_argument("--decode-depth", type=int, default=None, help="Override max decode recursion depth.")
    return parser


def _run_scan(args) -> int:
    config = _load_config(Path(args.config))

    mask = bool(config.get("mask_findings", True))
    if args.unmask:
        mask = False
    elif args.mask:
        mask = True

    cfg = ScanConfig(
        mask=mask,
        entropy_threshold=args.entropy_threshold if args.entropy_threshold is not None else float(config["entropy_threshold"]),
        entropy_min_length=int(config.get("entropy_min_length", 16)),
        decode_depth=args.decode_depth if args.decode_depth is not None else int(config["decode_depth"]),
    )

    if not Path(args.path).exists():
        print(f"TriagePII error: path not found: {args.path}", file=sys.stderr)
        return 2

    signatures = load_signatures()
    file_scores, summary = scan_path(args.path, cfg, signatures)

    unmask = not mask
    if args.json:
        print(report.render_json(file_scores, summary, unmask))
    elif args.md:
        print(report.render_md(file_scores, summary, unmask))
    else:
        print(report.render_cli(file_scores, summary, unmask))
    return 0


def main(argv=None) -> int:
    _reconfigure_stdout()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return _run_scan(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
