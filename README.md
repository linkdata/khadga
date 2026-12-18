# Khadga

Khadga is a Go agent in development for offline compromise assessments
of Linux systems. The supervisor assigns one runbook item at a time,
checks the output and records what passed. The current build supports
synthetic runs only.

## Go agent · synthetic item and recovery

The Go agent runs one synthetic runbook item, `S.1`, on Linux. It uses no
live settings, case data or credentials. The CLI starts its own loopback stub
on an ephemeral port when needed. Tests use an in-memory `httptest.Server`.

Use [Go 1.27.3](docs/go-sbom.md) on Linux. The cancellation test also uses
`/bin/bash` and `/bin/sleep`. Run from the repository root.

```sh
export GOENV=off GOTOOLCHAIN=local GOPROXY=off GOWORK=off CGO_ENABLED=0
go test ./...
go vet -buildvcs=false ./...
out=$(mktemp -d)
go build -buildvcs=false -trimpath -o "$out/khadga" ./cmd/khadga
"$out/khadga" synthetic
"$out/khadga" synthetic -omit  # intentional BLOCKED result, exit 1
```

The stub fragments a Responses `write` call. After `response.completed` the
worker validates the entire turn, creates `04_case/exports/synthetic.txt`
once and returns the result with the original call ID. The supervisor reopens
the file, checks its type and exact contents, then writes `04_case/progress.md`.
With `-omit`, the stub claims success without writing. A fresh attempt gets
the missing path. A second omission blocks the item.

### Restart a synthetic run

The CLI removes disposable runs on exit. Use `-keep` to print the private
scratch directory before the first attempt and retain it for recovery.

```sh
"$out/khadga" synthetic -keep            # optionally add -omit
"$out/khadga" synthetic -resume DIR       # use the printed scratch directory
```

Keep the entire scratch directory outside the checkout. The supervisor locks
it and atomically saves `run.json` alongside `project/`. It records the
attempt, deadline, input revision and permitted output before work starts.
It saves the write intent before opening the export and the result after
close. Only an independent file check earns an accepted SHA-256 digest.

On restart the supervisor checks the private record and live export inventory,
then regenerates `project/04_case/progress.md`. A clean restart of accepted or
blocked work makes no model requests. An interrupted attempt with no write
intent and no export can use the remaining retry within the original deadline.
An uncertain write leaves the run `PAUSED` for inspection, even if the file
looks complete. A changed or missing accepted export invalidates acceptance
and leaves the run `STOPPED`. Neither condition triggers another write.

The synthetic worker still runs in the supervisor process. The model can
only request the fixture's single export. A separate Linux test cancels
a fixed shell job and reaps its process group. Shell access from the model,
sandbox integration, live cases and report release remain out of scope.
