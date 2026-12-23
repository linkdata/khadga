# Khadga

Khadga investigates one raw disk or memory image on Linux. It runs forensic
tools in a sandbox and writes a draft for an examiner to verify.

## Set up once

[Prepare the host](docs/host-setup.md) and run `khadga synthetic` to test
the sandbox offline. Configure a [Chat Completions model](docs/settings.md)
in `~/.config/khadga/khadga.json`, including `model.token` for bearer
authentication. Run `khadga check-settings` to validate the private file.

**Starting an investigation allows the configured model and reviewer to
receive data from anywhere in the image.** Use only approved servers.

## Start or resume

Create a private folder outside the checkout. Put one verified working
copy in `evidence/` and start Khadga from its parent.

```sh
umask 077
mkdir -p foobar/evidence
# Place the image in foobar/evidence/ before continuing.
cd foobar
khadga
```

Repeat the same command in the same folder after an interruption. Keep
the image, settings, tools and project files intact. For a directed
investigation, put questions in `questions.md` alongside `evidence/` and
start with `khadga -brief questions.md`. Otherwise the investigation starts
blind. Use `khadga -h` for options, including the optional tool kit.

## Follow and verify

- At startup Khadga hashes the image and checks the sandbox tools. Long
  reads show bytes processed and a percentage. On resume Khadga also
  verifies the saved work before it continues.
- Watch the live chat on stdout or read `.khadga/chat.jsonl` later.
  Keep both private. JSON metrics are in `.khadga/metrics.json`.
- Follow `case/progress.md`. To request an interim report, run
  `touch .khadga/report-now` from another terminal in the project folder.
- At `TRIAGE_DRAFT`, check `case/triage.md` against the evidence and read
  any critiques in `case/reviews/`. Only the examiner can authorize release.

For offline text checks and generated images, use
[`khadga practice`](docs/go-assessment.md#offline-practice).

[Investigation and assessment guide](docs/go-assessment.md) ·
[Development and tests](docs/development.md) · [Software inventory](docs/go-sbom.md)
