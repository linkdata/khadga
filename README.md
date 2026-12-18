# Khadga

Khadga checks evidence coverage and produces an independently reviewed
forensic report. **Today it accepts generated test data only.** Keep real
evidence out of the exercise. The default model is an offline stub.

The planned workflow is to create a case directory, put your evidence
in it and run `khadga` there. For now, bare `khadga` prints usage.

## Run a practice assessment

Use Linux on amd64 or arm64, with [bubblewrap and user namespaces](docs/development.md#linux-sandbox).
From the checkout, build once with Go 1.27.3.

```sh
CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local go install -buildvcs=false ./cmd/khadga
export PATH="$(go env GOPATH)/bin:$PATH"
```

Make a directory, put the two generated files in it and run Khadga there.

```sh
practice=$(mktemp -d) && cd "$practice" || exit 1
printf 'ISFTEST-READY\n' > serial.log
printf '%s\n' 'ISFTEST_ENV=envmarker42' 'ISFTEST-KMSG test kernel log line' \
    '/tmp/isftest-open.txt' > mem.raw
khadga assess -guest . -keep
```

## Review the result

Khadga prints a private run directory and shows the chat as it works.
Open `project/05_report/assessment.md` there. Read the review in
`project/04_case/review.md`. The file `project/05_report/cited-files.sha256`
lists the hashes of the reviewed report and its sources.

`project/04_case/REPORT_DONE` records the release decision. `COMPLETE`
means the checks passed. The forensic verdict in this exercise is
`Inconclusive`. Treat a report without a marker as unfinished.

After an interruption, run `khadga assess -resume DIR` with the printed
run directory. Keep the entire directory private.

[Assessment and chat logs](docs/go-assessment.md) · [Settings](docs/settings.md) ·
[Development and tests](docs/development.md) · [Software inventory](docs/go-sbom.md)
