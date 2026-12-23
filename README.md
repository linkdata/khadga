# Khadga

Khadga inventories evidence in place and checks cited observations from
small text exports. It runs on Linux. The default model is an offline stub.

## Install

[Prepare a Linux host](docs/host-setup.md) on amd64 or arm64. The guide
covers installation, optional disk and memory tools, and offline checks.
Run `khadga synthetic` to verify the sandbox before opening a case.

## Start or resume a project

Use one private directory per investigation, outside the checkout.
Put originals in `evidence/`. For the default workflow, optional `.md` and
`.txt` files in the project root give the model instructions and context.

Try this offline example with generated records.

```sh
practice=$(mktemp -d) && cd "$practice" || exit 1
mkdir evidence
printf 'time=09:00 port=3051\ntime=09:05 port=3051\n' > evidence/service.txt
printf 'Check for repeated ports.\n' > brief.md
khadga
```

Repeat the same command in the project directory to resume. Keep the
evidence, brief and generated files unchanged. Run `khadga -h` for options.

Project runs print the live chat and final outcome to stdout. **Keep this
output private.** Read the chat later in `.khadga/chat.jsonl` and use
`.khadga/metrics.json` for machine-readable results.

- **INVENTORIED** means Khadga recorded file sizes and SHA-256 digests in
  `case/inventory.json`. Content analysis is pending.
- **PROBE_PASSED** means each source has a verified literal observation.
  Compare `case/findings.md` and `case/review.md` with the original lines.
  The stub scripts a passing review. No final report is issued.
- **RUNBOOK_PASSED** and **RUNBOOK_WITH_GAPS** apply only to
  [generated practice images](docs/go-assessment.md#generated-image-runbook).
  Check `case/progress.md` for results by image.
- **INCOMPLETE** means a check failed or work was interrupted. Read the
  diagnostic before restarting.

[Text coverage](docs/go-assessment.md#project-folders) currently accepts
up to eight small files totalling 8 KiB. Ordinary disk images receive an
inventory by default.

For [blind triage](docs/go-assessment.md#blind-disk-and-memory-triage) of
one raw disk or memory image, configure a [private model](docs/settings.md)
authorized to receive any data from the image. Run `khadga -triage -gateway -chat`.
For a blind run, a short survey hands off to the investigator. To start
directly with examiner questions, add `-brief questions.md` and place
that file in the project root. Other project notes stay out of triage.
Follow `case/progress.md`. To request an interim report, run
`touch .khadga/report-now` in the same project from another terminal.
At **TRIAGE_DRAFT**, check `case/triage.md` against
the evidence and inspect any critiques in `case/reviews/`. Only the examiner
can authorize release.

[Assessment guide](docs/go-assessment.md) · [Settings](docs/settings.md) ·
[Development and tests](docs/development.md) · [Software inventory](docs/go-sbom.md)
