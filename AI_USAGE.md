# AI Usage - TriagePII

Straight answer on how this was built: I designed the tool and drove every
decision, and I used an AI coding assistant to write the implementation from my
spec, my prompts, and my explanations of the logic. I did the thinking, the
assistant did a lot of the typing, and I reviewed and tested what came back
before it shipped. This note lays out which parts were mine and where the
assistant helped, so there is no grey area.

## The short version

TriagePII started as a written spec and build plan I wrote myself, the same
vertical-slice approach I have used for every tool this quarter. That spec is
the real work: the problem framing, the architecture, the scoring model, the
decode-versus-decrypt boundary, the safe-by-default masking rule, and the
entropy-tuning strategy were all decided before a line of code existed. From
there I had the assistant build it slice by slice against my definition of done,
and I checked each slice against what I actually asked for.

## What was mine

- **The whole design.** Where TriagePII sits in the Triage family (the data
  exposure layer, after alerts, vulns, and scripts), what it ingests, and what
  the output should look like for a SOC/DLP analyst.
- **The two ideas that make it different.** Decoding reversible encodings
  before scanning so hidden secrets actually get caught, and masking findings by
  default so the report never becomes a second leak. Both came from thinking
  about how real analysts get burned, not from a library.
- **The decode/decrypt boundary.** This was a deliberate call. The tool decodes
  what is genuinely reversible and flags what only looks encrypted as "key
  required" instead of pretending it can break AES or RSA. I would rather ship
  an honest tool than an overpromising one, and I wanted that stated as a
  feature, not buried as a limitation.
- **The masking rule.** I decided masking had to happen at the detector level,
  not just in the pretty CLI output, so the JSON export could not quietly leak
  what the terminal hid. That is a design constraint I set, and the code was
  built to enforce it.
- **The scoring model.** The weighted, transparent exposure score, the plain
  English reasons, and the hard-escalator rule (live credentials and
  government-ID / financial PII floor the verdict at HIGH) are the same
  transparent-scoring DNA I carried across the portfolio.
- **The entropy-tuning strategy.** This is the part these tools always get wrong
  by going noisy, so I put the thought in up front: a length floor, skipping
  known non-secret shapes like hash digests and UUIDs, a character-class check,
  decoding first, and treating guessy transforms as low-confidence. I explained
  that logic and the assistant implemented the guards.
- **The sample corpus.** I decided what the synthetic samples needed to prove:
  a clean file, plaintext PII, named secrets, a base64-hidden token for the
  decode path, a blob to flag as encrypted, and a false-positive trap. All
  values are fake by design.

## Where AI helped

- **Writing the code.** The assistant turned my spec and prompts into the actual
  Python modules (the scanner, detectors, decode engine, masking, scorer,
  reporter, and CLI). I described the behavior and the logic; it produced the
  implementation, and I directed the changes.
- **The boilerplate.** Argument parsing, the config loader, JSON and Markdown
  rendering, and the setup scripts are the kind of plumbing I was happy to hand
  off once I said how it should behave.
- **The test suite.** I said what needed to be proven (validators, the decode
  path, masking on by default, the scoring bands, end to end on the samples) and
  the assistant wrote the pytest cases to cover it.
- **Catching my own edge cases.** While building against my definition of done,
  a couple of real bugs surfaced and got fixed under my direction: ROT13 was
  manufacturing false findings because it "succeeds" on any input, and the
  entropy tokenizer was gluing a `key=` prefix onto a hash and defeating my hash
  guard. Both got fixed so the false-positive trap and the clean sample stay
  clean, which is exactly the behavior I specified.

## How it was verified

Everything was checked against the definition of done I wrote, not taken on
faith:

- `python -m triagepii scan samples/` produces a masked, exposure-scored
  worklist.
- `--unmask` reveals raw values, and the JSON export is masked identically to
  the CLI (I specifically wanted to confirm the JSON does not leak).
- The base64-hidden GitHub token in `build_hidden.log` is recovered through the
  decode path and scored HIGH.
- The high-entropy blob in `backup_blob.txt` is flagged as "looks encrypted,"
  never decrypted.
- The clean file and the false-positive trap (a sha256, an md5, and a UUID)
  produce no findings.
- The full pytest suite passes (14 tests).

Bottom line: the design, the logic, and the decisions are mine, and the
assistant was a fast pair of hands that wrote the code I directed. I reviewed
and tested all of it.
