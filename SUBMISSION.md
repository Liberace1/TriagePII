# TriagePII — Tool 4

**Theme: Human, Privacy & Trust-Centered Security**

TriagePII rounds out the Triage family. Point it at a pile of files or logs and
it tells you what PII and secrets are exposed (SSNs, cards, emails, phones, API
keys, tokens, passwords, private keys), how bad each finding is, and what to fix
first. Fully offline, no API keys, and it never executes the input.

Two things set it apart. First, it **decodes before it scans**: base64, hex,
gzip, URL encoding, and single-byte XOR get peeled back and rescanned, so a
token someone base64'd into a log line still gets caught (the same safe,
no-execution decode idea from TriageScript). Second, it's **masked by default at
the detector level**, so the CLI, the JSON export, and the web UI are all
masked. A privacy tool shouldn't become the leak. You flip to raw values with a
flag or a checkbox only when you need to verify or revoke something.

It's honest about crypto: it decodes what's reversible and flags anything that
looks encrypted as "key required" instead of pretending to break AES or RSA. It
ships with ~240 detection signatures (provider secret formats plus PII and
provider-agnostic generic patterns), a transparent weighted score, a
drag-and-drop local web UI, and a synthetic sample corpus.

**GitHub:** https://github.com/Liberace1/TriagePII
**Demo video:** https://github.com/Liberace1/TriagePII/blob/main/TriagePII.mp4

## Screenshots

Local web UI — drag-and-drop, masked by default:

![TriagePII web UI home](docs/ui-home.png)

Sample scan results — colour-coded verdicts, masked values, plain-English reasons:

![TriagePII sample results](docs/ui-results.png)
