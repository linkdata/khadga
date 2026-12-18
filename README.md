# Khadga

Khadga can check one small text export or run a practice assessment.
It runs on Linux. The default model is an offline stub.

The intended workflow is to make a case directory, put evidence in it
and run `khadga` there. Today, bare `khadga` prints usage. Extract the
records you want to examine with a forensic tool first.

## Install

Use Linux on amd64 or arm64 with [bubblewrap and user namespaces](docs/development.md#linux-sandbox).
From the checkout, build once with Go 1.27.3.

```sh
CGO_ENABLED=0 GOPROXY=off GOTOOLCHAIN=local go install -buildvcs=false ./cmd/khadga
export PATH="$(go env GOPATH)/bin:$PATH"
```

## Check a text export

Use a regular UTF-8 file with 2–200 nonblank lines, LF line endings and
at most 8 KiB. Try the offline workflow in a private directory.

```sh
practice=$(mktemp -d) && cd "$practice" || exit 1
printf '09:00 backup started\n09:05 backup completed\n' > events.txt
khadga assess -export events.txt
```

Khadga prints a private run directory and shows the chat as it works.
Open `project/04_case/findings.md` there. Compare both quotes with
`project/evidence/observations.txt`. **`PROBE_PASSED` verifies the quotes
and file checks.** You still need to assess the interpretation. The stub
only demonstrates the workflow.

To use a [private model](docs/go-assessment.md#use-a-private-model), first
check that every line may be shared with it. The entire export goes to
the selected server in two reads. Keep the run directory private.

After an interruption, use `khadga assess -resume DIR` with the printed
directory and repeat any gateway flags.

[Practice assessment and chat logs](docs/go-assessment.md) · [Settings](docs/settings.md) ·
[Development and tests](docs/development.md) · [Software inventory](docs/go-sbom.md)
