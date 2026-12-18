# Khadga

Khadga inventories evidence in place and checks cited observations from
small text exports. It runs on Linux. The default model is an offline stub.

## Install

Use Linux on amd64 or arm64 with [bubblewrap and user namespaces](docs/development.md#linux-sandbox).
From the checkout, build once with Go 1.27.3.

```sh
CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local go install -buildvcs=false ./cmd/khadga
export PATH="$(go env GOPATH)/bin:$PATH"
```

## Start or resume a project

Use one private directory per investigation, outside the checkout.
Put originals in `evidence/`. Optional `.md` and `.txt` files directly in
the project root give the model instructions, questions and context.

Try this offline example with generated records.

```sh
practice=$(mktemp -d) && cd "$practice" || exit 1
mkdir evidence
printf 'time=09:00 port=3051\ntime=09:05 port=3051\n' > evidence/service.txt
printf 'Check for repeated ports.\n' > brief.md
khadga
```

Run `khadga` again in the same directory to resume. Keep the evidence,
brief and generated files unchanged. Watch the chat in the terminal or
read `.khadga/chat.jsonl` later.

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
inventory by default. A separate [blind triage pilot](docs/go-assessment.md#blind-disk-triage)
lets the model choose read-only tools for a single raw image. Before selecting a
[private model](docs/go-assessment.md#use-a-private-model), make sure the
guidance and all evidence records may be shared with it.

[Assessment guide](docs/go-assessment.md) · [Settings](docs/settings.md) ·
[Development and tests](docs/development.md) · [Software inventory](docs/go-sbom.md)
