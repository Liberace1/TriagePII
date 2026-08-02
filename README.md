# TriagePII

**CSC-842 Tool 4 - Human, Privacy & Trust-Centered Security**

Point TriagePII at a pile of files or logs and it tells you what PII and secrets
are exposed, how bad it is, and what to fix first. It **decodes reversible
encodings before scanning** so hidden findings surface, **flags what looks
encrypted instead of pretending to break it**, and **masks every value by
default** so the report never becomes a second leak. Fully offline, no API keys,
never executes the input.

It completes the Triage family: TriageIQ (alerts), TriageSBOM (vulns),
TriageScript (scripts), and TriagePII (data exposure). The `--json` output feeds
back into TriageIQ.

## What sets it apart

- **Decodes before scanning.** Plain scanners (gitleaks, trufflehog) read raw
  text, so a base64'd token slips past. TriagePII peels back base64, hex, URL,
  gzip/zlib, ROT13, and single-byte XOR (recursive, depth-capped) and rescans
  what comes out.
- **Masked by default, at the detector level.** Values are masked as findings
  are built, so the CLI, JSON, and Markdown output are all masked. Raw values
  appear only with `--unmask`.
- **Honest crypto boundary.** It decodes what is reversible and flags a blob it
  cannot read as "looks encrypted - key required." It never claims to break
  AES/RSA. Decode what you can, flag what you can't.

## Run it

```bash
# get the code:
git clone https://github.com/Liberace1/TriagePII.git
cd TriagePII

# one command (creates a venv, installs, opens the web UI):
bash setup.sh            # Linux / macOS / Git Bash
.\setup.ps1              # Windows PowerShell

# manual:
python -m venv venv && pip install -r requirements.txt
python -m triagepii.web            # web UI at http://127.0.0.1:8770
python -m triagepii scan samples/  # or the CLI
```

`PyYAML` is the only dependency, and the tool still runs without it (it falls
back to the default config). Everything else is standard library.

## Web UI

`python -m triagepii.web` serves a drag-and-drop page at **http://127.0.0.1:8770**
(localhost only). Drop files or click *Try the sample corpus* for the same
masked, colour-coded worklist as the CLI. It stays masked in the browser too:
raw values appear only if you tick *reveal raw values*, which shows a warning
banner, and uploads are scanned in memory, never written to disk.

**Accepted file types:** `.log`, `.csv`, `.json`, `.txt`, `.env`, `.eml` (text
formats only). The page lists these, the browse dialog filters to them, and the
server rejects anything else — the scanner reads files as UTF-8 text, so
binaries, archives, and PDFs are not supported.

## Usage

```
python -m triagepii scan <file-or-dir> [--unmask | --mask] [--json | --md]
                                       [--entropy-threshold N] [--decode-depth N]
```

## Detection & scoring

| Layer | Catches |
|-------|---------|
| Named regex | ~240 signatures: 190+ provider secret formats, PII (SSN, cards by network, IBAN, national IDs, crypto, IP/MAC), and provider-agnostic generics |
| Shannon entropy | High-entropy strings no pattern caught (generic secrets) |
| Decode engine | Any of the above hidden in base64/hex/gzip/URL/XOR/ROT13 |
| Encrypted flag | High-entropy blobs that decode to binary |

The generic detectors catch secrets from services the tool has never heard of:
assignment-style `api_key=…` / `secret=…` / `token=…` / `password=…`, bearer and
authorization headers, credentials in a URL, database connection strings, and
SSH/PGP/age key material. Named findings never fire inside a hash or UUID, which
keeps the false-positive rate down.

Patterns live in [`data/signatures.json`](data/signatures.json) and are
extensible (add an object, it is loaded automatically). The provider rules are
adapted from [gitleaks](https://github.com/gitleaks/gitleaks) (MIT); the core,
PII, and generic detectors are original. Rebuild with
[`tools/generate_signatures.py`](tools/generate_signatures.py). The exposure score sums weighted, named reasons; live credentials
and gov-ID/financial PII hard-escalate to HIGH. Bands: `LOW / MEDIUM / HIGH /
CRITICAL`, plus `INFO` for encrypted-blob-only files.

**Entropy tuning** (where these tools get noisy): a single 4.0 threshold flags
hex digests and prose, so TriagePII biases for precision. It uses a length
floor, skips known non-secret shapes (md5/sha1/sha256 and UUIDs), requires mixed
character classes, decodes first, and treats ROT13/XOR as guesses whose only
trusted output is a named match. Entropy is the backstop; named patterns and
decoding do the work.

## Samples (synthetic, no real data)

| File | Proves |
|------|--------|
| `auth_server.log` | plaintext SSN, email, phone, AWS key, JWT |
| `app_secrets.env` | GitHub/Stripe/private key + a generic secret |
| `customers.csv` | Luhn-valid cards + emails |
| `build_hidden.log` | a GitHub token base64'd into a log (decode path) |
| `backup_blob.txt` | a high-entropy blob (flag-not-break) |
| `fp_trap.log` | a sha256, md5, and UUID - must NOT be flagged |
| `clean.log` | benign - no findings |

## Safety

Defensive, offline, zero-execution, and masked by default. It never runs input
and never claims to break encryption. All samples are synthetic; the repo holds
no real PII or live credentials.

## Tests & AI usage

`pip install pytest && python -m pytest -q` runs 14 tests. I designed the tool
and directed the build; an AI assistant wrote the code from my spec, and I
tested it. Details in [AI_USAGE.md](AI_USAGE.md).
