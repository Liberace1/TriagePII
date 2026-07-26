# AI Usage - TriagePII

I designed TriagePII and decided how it should work; an AI assistant wrote most
of the code from my spec and prompts, and I reviewed and tested what came back.

**Mine.** The design and every decision behind it: where it fits in the Triage
family, the two ideas that make it different (decode before scanning, mask by
default), the honest decode-versus-decrypt boundary, applying masking at the
detector level so nothing leaks through the JSON, the weighted scoring with hard
escalators, and the entropy-tuning approach that keeps it from getting noisy. I
also decided what each synthetic sample needed to prove.

**AI's part.** Turning that into working Python: the scanner, detectors, decode
engine, masking, scorer, reporter, CLI, and the web UI, plus the boilerplate and
the tests. I described the behaviour and the logic; it wrote the code and I
directed the changes.

**How I checked it.** I ran the tool and read the output, not just the tests. I
opened the web UI and confirmed the worklist, the colour-coded verdicts, and
that values stay masked until I choose to unmask. I inspected the generated
sample files to make sure each one proved what I wanted (a clean file, plaintext
PII, a base64-hidden token, an "encrypted" blob, and a false-positive trap). The
14-test suite passes.

The design, logic, and decisions are mine. The assistant was fast hands on the
keyboard, and I verified the result.
