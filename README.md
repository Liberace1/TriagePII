# TriagePII

**CSC-842 Tool 4 - Human, Privacy & Trust-Centered Security**

Point TriagePII at a pile of files or logs and it tells you what PII and
secrets are exposed, how bad it is, and what to fix first. It **decodes
reversible encodings before scanning** so hidden findings surface, **flags what
looks encrypted instead of pretending to break it**, and **masks every value by
default** so the report itself never becomes a second leak. Fully offline, no
API keys, and it never executes the input.

It rounds out the Triage family: TriageIQ (alerts) -> TriageSBOM (vulns) ->
TriageScript (scripts) -> **TriagePII (data exposure)**. The `--json` output is
shaped to feed back into TriageIQ.

## Two things it does that gitleaks/trufflehog don't

1. **Decodes before it scans.** Plain scanners read raw text, so a token
   base64'd into a log line walks right past them. TriagePII peels back
   reversible encodings (base64, hex, URL, gzip/zlib, ROT13, single-byte XOR),
   recursively and depth-capped, and rescans what comes out. What people think
   they hid gets caught.
2. **Masked by default, at the detector level.** A privacy tool that prints
   live SSNs and working keys in its report just moves the leak into your ticket
   queue. TriagePII masks findings as they are created, so **CLI, JSON, and
   Markdown output are all masked** - not just the pretty CLI. Raw values only
   ever appear when you explicitly pass `--unmask`.

## The decode / decrypt boundary (read this)

TriagePII is deliberately honest about cryptography:

- **It decodes** what is reversible with no key: base64, hex, URL-encoding,
  gzip/zlib, ROT13, single-byte XOR. Decoding is **pure data transformation** -
  no `eval`, no `exec`, no `subprocess`. Same zero-execution guarantee as
  TriageScript.
- **It does not decrypt real encryption.** A high-entropy blob that does not
  decode to readable text is surfaced as **"looks encrypted - key required"**,
  so the analyst knows where to look. It never claims to break AES/RSA. Decode
  what you can, flag what you can't.

## Safe-by-default masking

- **Default:** masked, revealing just enough to identify and revoke -
  `AKIA••••••••MPLE`, `•••-••-6789`, `sk_live_••••••••ey00`.
- **Policy:** `mask_findings: true` in `config.yaml` sets it org-wide.
- **Per run:** `--unmask` reveals raw values (for verify/revoke); `--mask`
  forces masking. The flag beats the config.
- Masking is applied in the scanner as findings are built, so no report layer
  can leak - this closes the classic "pretty output masks but JSON leaks" bug.

## Run it

**One command** (creates a venv, installs, opens the web UI in your browser):

```bash
# Linux / macOS / Kali / Git Bash:
bash setup.sh
# Windows PowerShell:
.\setup.ps1
```

**Manual:**

```bash
python -m venv venv
# activate:  Windows  .\venv\Scripts\Activate.ps1  |  Linux/macOS  source venv/bin/activate
pip install -r requirements.txt

python -m triagepii.web            # web UI at http://127.0.0.1:8770
python -m triagepii scan samples/  # or the command line
```

## Web UI

`python -m triagepii.web` serves a local, drag-and-drop interface at
**http://127.0.0.1:8770** (localhost only, no network). Drop files or logs onto
the page, or click **Try the sample corpus**, and you get the same masked,
exposure-scored worklist as the CLI - colour-coded verdict cards, plain-English
reasons, and "decoded via base64" badges where a secret was un-hidden.

It is **masked by default in the browser too**: the page only contains raw
values if you explicitly tick *reveal raw values* for that scan, and doing so
shows a warning banner. Uploaded content is scanned in memory and never written
to disk. Same stdlib-only, zero-execution guarantees as the CLI - no Flask, no
added dependencies.

## Usage

```
python -m triagepii scan <file-or-dir> [options]

  --unmask                reveal raw values (overrides config)
  --mask                  force masking (overrides config)
  --json                  machine-readable output (masked unless --unmask)
  --md                    Markdown ticket report
  --entropy-threshold N   override entropy threshold (bits/char)
  --decode-depth N        override max decode recursion depth
  --config PATH           path to config.yaml
```

## What it detects

| Layer | Catches |
|-------|---------|
| Named regex | SSN (range-checked), credit card (Luhn-valid), email, phone, JWT, private-key headers, AWS `AKIA…`, GitHub `ghp_…`, Stripe `sk_live_…` |
| Shannon entropy | High-entropy strings no named pattern caught - generic/unknown secrets |
| Decode engine | Any of the above hidden inside base64/hex/gzip/URL/XOR/ROT13 |
| Encrypted flag | High-entropy blobs that decode to binary - "looks encrypted, key required" |

Patterns live in [`data/signatures.json`](data/signatures.json) and are
extensible - add an object, it's picked up automatically.

## Scoring

Exposure score is a sum of weighted, named contributions; every point shows its
plain-English reason. Live-format credentials and government-ID/financial PII
are **hard escalators** that floor a file at HIGH. Findings recovered only after
decoding get a depth-scaled bonus (they were actively hidden). Per-file bands:
`LOW / MEDIUM / HIGH / CRITICAL`, plus `INFO` for files whose only finding is an
"encrypted blob" flag.

## Entropy tuning (where these tools get noisy)

A single global threshold is the wrong tool. base64-charset secrets sit around
5-6 bits/char, hex digests cap at 4.0, and English prose runs ~3.5-4.5, so a
flat 4.0 flags hashes and prose. TriagePII biases the entropy layer toward
**precision** with layered guards, tunable in `config.yaml`:

- a length floor (`entropy_min_length`, default 16),
- known-shape exclusion: md5/sha1/sha256 hex digests and UUIDs are recognized
  and skipped (they look random but are not secrets),
- a character-class gate (a real key mixes letters/digits/symbols),
- decode-first: if a token cleanly decodes to readable text, it's handled by the
  decode path, not flagged as a raw blob,
- ROT13/XOR are treated as low-confidence guesses - only *named* matches from
  them are trusted, never entropy, so they can't manufacture false positives.

Entropy is the **backstop** for unknown formats; named patterns and decoding do
the heavy lifting, which keeps the worklist clean.

## Sample corpus (synthetic, no real data)

Everything in [`samples/`](samples/) is fake but realistically formatted - cards
pass Luhn but map to no real account, keys use documented example values:

| File | Demonstrates |
|------|--------------|
| `auth_server.log` | plaintext SSN, email, phone, AWS key, JWT |
| `app_secrets.env` | GitHub/Stripe/private key + a generic high-entropy secret |
| `customers.csv` | Luhn-valid cards + emails |
| `build_hidden.log` | a GitHub token base64'd into a log line (decode path) |
| `backup_blob.txt` | a high-entropy blob (flag-not-break path) |
| `fp_trap.log` | a sha256, an md5, and a UUID - must NOT be flagged |
| `clean.log` | benign - must score LOW / produce no findings |

## Safety & ethics

- Defensive privacy tool. It finds and helps remediate exposure; it does not
  exfiltrate or transmit anything (offline, zero network).
- Zero execution and decode-only: it never runs input and never claims to break
  encryption.
- Safe-by-default output: masked so the report is not a second leak.
- Bundled samples are synthetic; the repo carries no real PII or live
  credentials.

## Tests

```bash
pip install pytest
python -m pytest -q          # 14 tests: validators, decode, masking, scoring, e2e
```

## AI usage

I designed TriagePII and made every decision; an AI coding assistant wrote the
implementation from my spec, prompts, and logic, and I reviewed and tested it.
The full breakdown of what was mine and where the assistant helped is in
[AI_USAGE.md](AI_USAGE.md).

## Layout

```
triagepii/  cli · web · scanner · detectors · signatures · decode · mask · scorer · report
data/signatures.json   extensible named patterns
config.yaml            mask_findings · entropy_threshold · decode_depth
samples/               synthetic corpus
tests/                 pytest suite
```
