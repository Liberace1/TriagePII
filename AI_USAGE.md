# AI Usage - TriagePII

I designed TriagePII and decided how it should work; an AI assistant wrote most
of the code from my spec and prompts, and I reviewed and tested what came back.
The design, the decisions, and the verification were the real work, and they
were mine.

## What I did

**Designed the whole tool.** Before any code existed I wrote a full spec and
build plan: the problem it solves, the architecture, the module breakdown, the
scoring model, the decode-versus-decrypt boundary, the masking rules, and the
sample corpus. TriagePII is the fourth tool in a portfolio I built this quarter
(TriageIQ, TriageSBOM, TriageScript, TriagePII), and I designed it to carry the
same DNA as the others: transparent weighted scoring, plain-English reasons, a
ranked worklist, and `--json` that feeds back into TriageIQ.

**Made the technical decisions.** These were mine to call:

- decode reversible encodings before scanning, and flag (not fake-break) real
  encryption;
- mask at the detector level so the JSON export cannot leak what the CLI hides;
- the detection strategy, the categories and weights, and the hard-escalator
  rule (live credentials and gov-ID/financial PII floor a file at HIGH). I wrote
  the core, PII, and provider-agnostic generic detectors; the ~190 named provider
  rules are adapted from gitleaks (MIT) and credited in the signature file;
- the verdict bands, including a separate INFO band for encrypted-blob-only files;
- the masking style per data type (reveal the last 4, keep an identifying
  prefix, redact keys);
- the entropy-tuning strategy that keeps it quiet: a length floor, skipping
  hashes and UUIDs, a character-class gate, and treating ROT13/XOR as
  low-confidence guesses.

**Drove the build.** I worked slice by slice the same way I have all quarter:
get one path working end to end, then widen. I set the definition of done and
checked the build against it at each step, and I directed the fixes when the
behaviour was wrong.

**Added the UI and tested it.** I asked for the web UI and reviewed how it looked
and behaved: the drag-and-drop flow, the colour-coded verdict cards, and that
values stay masked in the browser until I explicitly unmask. I also confirmed
the JSON export stays masked, so the report is never the leak.

**Inspected the samples.** I went through the generated sample corpus file by
file to make sure each one proves what I wanted: a clean file that stays LOW,
plaintext PII, named secrets, a base64-hidden token that only the decode path
catches, an "encrypted" blob that gets flagged not broken, and a false-positive
trap (a sha256, an md5, and a UUID) that must produce nothing.

## What the AI did

Turned my design into working Python: the scanner, detectors, decode engine,
masking, scorer, reporter, CLI, and web UI, plus the boilerplate and the test
suite. I described the behaviour and the logic; it wrote the code and I directed
the changes.

## Bottom line

The design, the decisions, and the verification are mine. The assistant was fast
hands on the keyboard, and I owned everything around it.
