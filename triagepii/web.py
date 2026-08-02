"""Local web UI (stdlib only, 127.0.0.1, offline, zero-execution).

Masked by default like the CLI: raw values appear only when the user ticks
"reveal raw values". Uploads are scanned in memory, never written to disk.

    python -m triagepii.web            # http://127.0.0.1:8770
"""
from __future__ import annotations

import argparse
import html
import os
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from triagepii.scanner import ScanConfig, scan_path, scan_text
from triagepii.scorer import FileScore, rank_worklist, score_file
from triagepii.signatures import load_signatures

MAX_UPLOAD = 25 * 1024 * 1024  # 25 MB cap
# Only these text-based formats are accepted. Anything else is rejected before scanning:
# the scanner reads files as UTF-8 text, so binaries/archives/PDFs produce garbage or noise.
ACCEPTED_EXTS = (".log", ".csv", ".json", ".txt", ".env", ".eml")
ACCEPTED_LABEL = ", ".join(ACCEPTED_EXTS)   # human-readable, e.g. ".log, .csv, ..."
ACCEPTED_ATTR = ",".join(ACCEPTED_EXTS)     # for the <input accept="..."> attribute
SAMPLES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, "samples"))
_SIGNATURES = load_signatures()


def _is_accepted(filename: str) -> bool:
    """True if the filename ends with an accepted extension (case-insensitive)."""
    return filename.lower().endswith(ACCEPTED_EXTS)

VERDICT_COLOR = {
    "CRITICAL": "#ff4d4f",
    "HIGH": "#ff922b",
    "MEDIUM": "#fcc419",
    "LOW": "#51cf66",
    "INFO": "#4dabf7",
}
VERDICT_HINT = {
    "CRITICAL": "live credential or high-harm PII exposed",
    "HIGH": "sensitive exposure - remediate",
    "MEDIUM": "review",
    "LOW": "low-harm or benign",
    "INFO": "informational - needs analyst follow-up",
}
CATEGORY_LABEL = {
    "secret_live": "live secret",
    "secret_token": "token",
    "secret_generic": "generic secret",
    "pii_gov_id": "gov ID",
    "pii_financial": "financial",
    "pii_contact": "contact PII",
    "encrypted": "encrypted",
}

PAGE_CSS = """
* { box-sizing:border-box; }
body { margin:0; font-family:'Segoe UI',system-ui,sans-serif; background:#0d1117; color:#e6edf3; }
a { color:#58a6ff; text-decoration:none; }
.wrap { max-width:960px; margin:0 auto; padding:32px 20px 72px; }
.header { display:flex; align-items:center; gap:14px; }
.logo { width:46px;height:46px;border-radius:11px;background:linear-gradient(135deg,#1f6feb,#2ea043);
        display:flex;align-items:center;justify-content:center;font-size:15px;font-weight:800;color:#fff;letter-spacing:.5px; }
h1 { font-size:26px; margin:0; }
.tagline { color:#8b949e; font-size:14px; margin:4px 0 18px; }
.badges { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:24px; }
.badge { font-size:12px; padding:4px 11px; border-radius:20px; background:#161b22; border:1px solid #30363d; color:#9fb0c0; }
.badge b { color:#3fb950; }
.card { background:#161b22; border:1px solid #30363d; border-radius:14px; padding:22px; margin-bottom:18px; }
.drop { border:2px dashed #30363d; border-radius:14px; padding:42px 20px; text-align:center; transition:.15s; cursor:pointer; background:#0f141b; }
.drop.hover { border-color:#58a6ff; background:#111b2b; }
.drop h3 { margin:0 0 6px; font-weight:600; }
.drop p { margin:0; color:#8b949e; font-size:13px; }
.actions { display:flex; gap:12px; justify-content:center; align-items:center; margin-top:18px; flex-wrap:wrap; }
.btn { display:inline-block; background:#238636; color:#fff; border:0; padding:10px 22px; border-radius:8px; font-size:14px; font-weight:600; cursor:pointer; }
.btn:hover { background:#2ea043; }
.btn-alt { background:transparent; border:1px solid #30363d; color:#c9d1d9; }
.btn-alt:hover { border-color:#58a6ff; }
.opt { display:flex; align-items:center; justify-content:center; gap:8px; margin-top:16px; color:#8b949e; font-size:13px; }
.summary { display:flex; gap:22px; flex-wrap:wrap; align-items:baseline; }
.summary .big { font-size:30px; font-weight:800; }
.summary .lbl { color:#8b949e; font-size:13px; }
.fs { border-left:4px solid #30363d; padding:2px 0 2px 16px; margin-bottom:20px; }
.fs-head { display:flex; align-items:center; gap:12px; flex-wrap:wrap; }
.verdict { font-weight:800; font-size:15px; letter-spacing:.5px; }
.fname { font-family:Consolas,monospace; color:#c9d1d9; word-break:break-all; }
.vscore { color:#6e7681; font-size:12px; }
.bar { height:8px; border-radius:6px; background:#0d1117; border:1px solid #30363d; overflow:hidden; margin:10px 0 14px; max-width:340px; }
.bar>span { display:block; height:100%; }
.finding { display:flex; gap:10px; padding:9px 0; border-top:1px solid #21262d; }
.finding:first-of-type { border-top:0; }
.fmark { color:#f85149; font-weight:700; }
.fmark.info { color:#4dabf7; }
.fbody { flex:1; }
.fname2 { font-weight:600; }
.fval { font-family:Consolas,monospace; background:#0d1117; border:1px solid #21262d; border-radius:6px; padding:2px 7px; margin-left:6px; font-size:13px; word-break:break-all; }
.freason { color:#8b949e; font-size:12.5px; margin-top:3px; }
.tag { font-size:11px; padding:2px 8px; border-radius:6px; background:#1f2937; color:#9fb0c0; white-space:nowrap; height:fit-content; }
.chain { font-size:11px; padding:2px 8px; border-radius:6px; background:#1c2b1f; color:#7ee2a8; white-space:nowrap; height:fit-content; }
.warn { border:1px solid #7a3d12; background:#2a1a0d; color:#ffb454; padding:12px 16px; border-radius:10px; margin-bottom:18px; font-size:13.5px; }
.err { border-color:#4d2226; background:#20141550; }
.err h3 { color:#ff7b72; margin:0 0 6px; }
.footnote { color:#6e7681; font-size:12px; margin-top:26px; text-align:center; }
.back { display:inline-block; margin-top:8px; }
"""


def _page(body: str) -> bytes:
    doc = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>TriagePII</title><style>" + PAGE_CSS + "</style></head><body><div class='wrap'>"
        "<div class='header'><div class='logo'>PII</div><div><h1>TriagePII</h1></div></div>"
        "<div class='tagline'>Local PII &amp; secret triage &middot; decodes before scanning &middot; masked by default</div>"
        "<div class='badges'>"
        "<span class='badge'><b>Offline</b> &middot; no network</span>"
        "<span class='badge'><b>Zero-execution</b> &middot; read-only</span>"
        "<span class='badge'><b>Masked by default</b> &middot; the report is not a leak</span>"
        "<span class='badge'><b>Local only</b> &middot; 127.0.0.1</span>"
        "</div>" + body +
        "<div class='footnote'>TriagePII &middot; CSC-842 &middot; decodes what it can, flags what it can't &mdash; never fakes decryption</div>"
        "</div></body></html>"
    )
    return doc.encode("utf-8")


def render_index(message: str = "") -> bytes:
    msg = f"<div class='card err'><h3>Could not scan</h3><p>{html.escape(message)}</p></div>" if message else ""
    body = (
        msg +
        "<form class='card' method='POST' action='/scan' enctype='multipart/form-data' id='f'>"
        "<div class='drop' id='drop'>"
        "<h3>Drop files or logs here to scan for exposed PII &amp; secrets</h3>"
        f"<p>or click to browse &middot; accepted types: {ACCEPTED_LABEL} &middot; multiple allowed</p>"
        f"<input id='file' name='file' type='file' accept='{ACCEPTED_ATTR}' multiple style='display:none'>"
        "</div>"
        "<div class='opt'>"
        "<label><input type='checkbox' name='unmask' value='1'> reveal raw values (unmask) &mdash; only if you must verify/revoke</label>"
        "</div>"
        "<div class='actions'>"
        "<button class='btn' type='submit'>Scan for exposure</button>"
        "<a class='btn btn-alt' href='/sample'>Try the sample corpus</a>"
        "</div>"
        "</form>"
        "<script>"
        "const d=document.getElementById('drop'),i=document.getElementById('file'),f=document.getElementById('f');"
        "d.addEventListener('click',()=>i.click());"
        "['dragenter','dragover'].forEach(e=>d.addEventListener(e,ev=>{ev.preventDefault();d.classList.add('hover')}));"
        "['dragleave','drop'].forEach(e=>d.addEventListener(e,ev=>{ev.preventDefault();d.classList.remove('hover')}));"
        "d.addEventListener('drop',ev=>{ev.preventDefault();if(ev.dataTransfer.files.length){i.files=ev.dataTransfer.files;f.submit();}});"
        "i.addEventListener('change',()=>{if(i.files.length)f.submit();});"
        "</script>"
    )
    return _page(body)


def _finding_row(f) -> str:
    is_enc = f.category == "encrypted"
    mark = "<span class='fmark info'>[!]</span>" if is_enc else "<span class='fmark'>[+]</span>"
    tag = CATEGORY_LABEL.get(f.category, f.category)
    chain = f"<span class='chain'>decoded via {html.escape(f.chain)}</span>" if f.chain else ""
    loc = f"line {f.line}" if f.line else ""
    return (
        "<div class='finding'>" + mark +
        "<div class='fbody'>"
        f"<span class='fname2'>{html.escape(f.name)}</span>"
        f"<span class='fval'>{html.escape(f.value)}</span>"
        f"<div class='freason'>{html.escape(f.reason)} {('&middot; ' + loc) if loc else ''}</div>"
        "</div>"
        f"<span class='tag'>{html.escape(tag)}</span>{chain}"
        "</div>"
    )


def _filescore_block(fs: FileScore) -> str:
    color = VERDICT_COLOR.get(fs.verdict, "#8b949e")
    hint = VERDICT_HINT.get(fs.verdict, "")
    pct = min(fs.score, 100)
    rows = "".join(_finding_row(f) for f in fs.findings)
    return (
        f"<div class='fs' style='border-left-color:{color}'>"
        "<div class='fs-head'>"
        f"<span class='verdict' style='color:{color}'>{html.escape(fs.verdict)}</span>"
        f"<span class='fname'>{html.escape(fs.source)}</span>"
        f"<span class='vscore'>score {fs.score}/100 &middot; {hint}</span>"
        "</div>"
        f"<div class='bar'><span style='width:{pct}%;background:{color}'></span></div>"
        f"{rows}</div>"
    )


def render_results(file_scores: list[FileScore], summary: dict, unmask: bool) -> bytes:
    ranked = rank_worklist(file_scores)
    warn = (
        "<div class='warn'><b>Values are UNMASKED.</b> This page shows raw secrets and PII "
        "&mdash; do not paste it into a ticket or chat. Close it when done.</div>"
        if unmask else ""
    )
    summary_card = (
        "<div class='card'><div class='summary'>"
        f"<div><div class='big'>{summary['total_files']}</div><div class='lbl'>files scanned</div></div>"
        f"<div><div class='big' style='color:#ff922b'>{summary['files_with_findings']}</div><div class='lbl'>with findings</div></div>"
        f"<div><div class='big'>{'RAW' if unmask else 'MASKED'}</div><div class='lbl'>value display</div></div>"
        "</div></div>"
    )

    if not ranked:
        body = warn + summary_card + (
            "<div class='card'><p>No PII or secrets detected. Nothing exposed in what you scanned.</p></div>"
            "<a class='btn btn-alt back' href='/'>&larr; Scan something else</a>"
        )
        return _page(body)

    blocks = "".join(_filescore_block(fs) for fs in ranked)
    body = warn + summary_card + f"<div class='card'>{blocks}</div>" + "<a class='btn btn-alt back' href='/'>&larr; Scan something else</a>"
    return _page(body)


def _parse_multipart(body: bytes, content_type: str):
    """Return (files: list[(filename, bytes)], fields: dict[str,str])."""
    files: list[tuple[str, bytes]] = []
    fields: dict[str, str] = {}
    marker = "boundary="
    if marker not in content_type:
        return files, fields
    boundary = content_type.split(marker, 1)[1].strip().strip('"')
    delim = ("--" + boundary).encode()
    for part in body.split(delim):
        head_end = part.find(b"\r\n\r\n")
        if head_end == -1:
            continue
        headers = part[:head_end].decode("latin-1", "replace")
        if 'name="' not in headers:
            continue
        name = headers.split('name="', 1)[1].split('"', 1)[0]
        data = part[head_end + 4:]
        if data.endswith(b"\r\n"):
            data = data[:-2]
        if "filename=" in headers:
            fname = headers.split("filename=", 1)[1].split("\r\n", 1)[0].strip().strip('"')
            if fname and data:
                files.append((os.path.basename(fname), data))
        else:
            fields[name] = data.decode("utf-8", "replace").strip()
    return files, fields


def _scan_uploads(files, cfg: ScanConfig):
    file_scores: list[FileScore] = []
    for fname, data in files:
        text = data.decode("utf-8", "replace")
        findings = scan_text(text, fname, _SIGNATURES, cfg)
        if findings:
            file_scores.append(score_file(fname, findings))
    summary = {"root": f"{len(files)} uploaded file(s)", "total_files": len(files), "files_with_findings": len(file_scores)}
    return file_scores, summary


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the console quiet
        pass

    def _send(self, payload: bytes, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(render_index())
        elif self.path.startswith("/sample"):
            unmask = "unmask=1" in self.path
            cfg = ScanConfig(mask=not unmask)
            if not os.path.isdir(SAMPLES_DIR):
                self._send(render_index("Bundled samples/ folder was not found next to the tool."))
                return
            file_scores, summary = scan_path(SAMPLES_DIR, cfg, _SIGNATURES)
            summary["root"] = "samples/"
            self._send(render_results(file_scores, summary, unmask))
        elif self.path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
        else:
            self._send(render_index(), 404)

    def do_POST(self):
        if self.path != "/scan":
            self._send(render_index(), 404)
            return
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0 or length > MAX_UPLOAD:
            self._send(render_index("No file received, or it exceeds the 25 MB limit."))
            return
        body = self.rfile.read(length)
        files, fields = _parse_multipart(body, self.headers.get("Content-Type", ""))
        if not files:
            self._send(render_index("No file was received. Please choose a file to scan."))
            return
        # Reject unsupported types server-side (the browser accept= filter is bypassable
        # via drag-drop or a crafted request, so this is the real enforcement).
        rejected = [fn for fn, _ in files if not _is_accepted(fn)]
        if rejected:
            shown = ", ".join(rejected[:5])
            more = f" (+{len(rejected) - 5} more)" if len(rejected) > 5 else ""
            self._send(render_index(
                f"Unsupported file type: {shown}{more}. Accepted types are: {ACCEPTED_LABEL}."
            ))
            return
        unmask = fields.get("unmask") in ("1", "on", "true")
        cfg = ScanConfig(mask=not unmask)
        file_scores, summary = _scan_uploads(files, cfg)
        self._send(render_results(file_scores, summary, unmask))


def main() -> int:
    parser = argparse.ArgumentParser(description="TriagePII local web UI (offline, zero-execution, masked by default).")
    parser.add_argument("--port", type=int, default=8770)
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default localhost only)")
    parser.add_argument("--no-browser", action="store_true", help="do not auto-open a browser")
    args = parser.parse_args()

    server = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://{args.host}:{args.port}"
    print(f"TriagePII UI  ->  {url}   (Ctrl+C to stop)")
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
