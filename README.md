# Khadga

Khadga is a Go agent in development for offline compromise assessments
of Linux systems. The supervisor assigns one runbook item at a time,
checks the output and records what passed. The current build supports
synthetic runs only. Start with the [stub item](#run-the-synthetic-item)
or run a [synthetic assessment](docs/go-assessment.md) to exercise coverage,
independent review and release on a generated guest capture. The assessment
[displays and retains the chat](docs/go-assessment.md#monitor-and-retain-the-chat),
including reasoning text returned by the model.

## Run the synthetic item

Khadga supports **Linux only** on amd64 and arm64. The `synthetic` command
runs item `S.1` using a scratch project and a local stub model. By default
it reads no host settings. It uses no case data or credentials.

Use [Go 1.27.3](docs/go-sbom.md) to build and test offline. To run the CLI
or the full integration suite, use an unprivileged account with working user
namespaces and `/usr/bin/bwrap`. See [Linux sandbox requirements](#linux-sandbox).
Run from the repository root.

```sh
export GOENV=off GOTOOLCHAIN=local GOPROXY=off GOWORK=off CGO_ENABLED=0
go test ./...
go vet -buildvcs=false ./...
KHADGA_SANDBOX_TEST=1 go test -count=1 -timeout=90s ./...
out=$(mktemp -d)
go build -buildvcs=false -trimpath -o "$out/khadga" ./cmd/khadga
"$out/khadga" synthetic
"$out/khadga" synthetic -omit  # intentional BLOCKED result, exit 1
```

The stub fragments a Responses `write` call. After `response.completed` the
worker validates the entire turn, creates `04_case/exports/synthetic.txt`
once and returns the result with the original call ID. A separate read-only
worker inspects the export. The supervisor checks the file and digest against
the expected result before marking the item complete in `04_case/progress.md`.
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

## Local settings

Use `khadga check-settings` to validate `~/.config/khadga/local.json` without
starting a worker or contacting a model. Keep the file outside the checkout.
This example uses a fictitious host and shows all five optional settings
with their defaults.

```json
{
  "model": {
    "host": "stub.invalid",
    "port": 8080,
    "id": "synthetic",
    "inner_port": 11434
  },
  "limits": {
    "first_output": "60m",
    "item": "4h",
    "turns": 32
  },
  "sandbox": {
    "read_only_mounts": []
  }
}
```

Only `model.host`, `model.port` and `model.id` are required. Use a hostname or
IP address without a URL scheme, a port from 1 to 65535 and a nonblank model
ID of at most 512 bytes. The relay port uses the same range. Time limits
take positive Go durations such as `250ms` or `1h15m`. Turns must be a positive
integer. Mount entries must be clean absolute paths.

The supervisor reads the file once before starting work. It accepts a
single JSON object up to 1 MiB and rejects duplicate or unknown fields,
`null` and trailing data. The path from the home directory to `local.json`
must contain no symlinks. Field names are case-sensitive. Values stay
literal. Project settings, `local.conf` and shell expansion are ignored.

Use `khadga synthetic -settings` to exercise the model ID, private relay
port and limits against the stub. The configured upstream address and
additional mounts are validated only. This command never connects to
that address or mounts those paths. Independent checks get no model settings.
For a retained run, use `khadga synthetic -settings -resume DIR` with the
same effective settings. Restart refuses a changed model ID, relay port
or limit and preserves the original deadline.

## Case failure tests

The private record tracks the case separately from the item and report.
For example, `synthetic -omit` leaves `S.1` blocked after two attempts.
The case is still `RUNNING` with one failure and the report is `INCOMPLETE`.
The tests add read-only synthetic items to exercise the following rules.

| Event | Supervisor action |
|---|---|
| An independent item exhausts its retry or time budget | Count its final operational cause once. A different cause starts a new count at one. Pause on the third consecutive failure with the same cause. |
| An item passes, including on retry, or encounters an evidence gap | Clear the count and continue independent work. |
| An item is N/A or skipped because a prerequisite failed | Leave the count unchanged. |
| The model is unreachable or the disk fills up | Pause immediately. Inference timeouts instead use the ordinary retry and counting rules. |
| An integrity or sandbox check fails | Stop immediately. |

Restart checks the recorded items and export before continuing. Paused and
stopped cases cannot release a report or keep `04_case/REPORT_DONE`.
The disk tests inject `ENOSPC` after writing a partial export. If saving
the pause also fails, the CLI reports the error on stderr. The earlier
write intent survives, so restart rejects the partial file and leaves
the run paused without repeating the write.

## Execution limits

The supervisor records the effective limits and absolute deadlines in
`run.json`. The earliest deadline wins. One corrective retry gets fresh
turn and call budgets and shares the original item and case deadlines.

| Scope | Synthetic default |
|---|---|
| Model request | 30 seconds to connect, 60 minutes to first output, 10 minutes of inactivity thereafter |
| Stream | 1 MiB per event, 16 MiB per response, including framing and keepalives |
| Attempt | 32 turns, 64 tool calls, stop after 3 identical calls with unchanged results |
| Command | 15 minutes, or 4 hours for a designated long job |
| Command preview | First 16 KiB or 200 lines, whichever comes first |
| Item | 4 hours, or 12 hours for a heavy item |
| Case | 48 hours including review and fixes |

Headers and keepalives do not refresh the output clock. During a tool call,
the stream clock stops while the item and case clocks keep running.
A batch that would exceed the remaining call budget fails before any call
runs. The stub counts serialized request bytes, including tools and replay,
against 80% of a 64 KiB context.
The assessment also records server-reported token counts when available.
The byte budget is independent of model-specific token capacity.

Case expiry pauses the run. Use `synthetic -no-case-deadline` on a new run
or add the flag to `synthetic -resume DIR` to disable only the case clock.
The choice persists. An expired item gets no extra time.

The tests use Go's controlled clock and fixed shell commands. Command output
streams in full to a scratch export. The preview identifies the saved path
and flags truncation. The model still has no shell access.

## Linux sandbox

The supervisor launches the same binary under bubblewrap for every attempt
and independent check. The launcher expects a merged `/usr` layout and
bubblewrap with descriptor-based bind mounts and `--disable-userns`
(tested with 0.11.1). The worker checks its privileges, network namespace,
descriptors and mount permissions before starting work. A failed isolation
check stops the run. There is no unsandboxed fallback.

Each worker gets a private home, temporary directories and loopback network.
Only model sessions receive a relay socket. The default route forwards
`POST /v1/responses` to a loopback stub. Only `assess -gateway` can select
an upstream server. Each relay permits one fixed path. Separate pipes carry
the task and bounded worker results. The supervisor owns the acceptance
decision. A worker cannot mark an item complete.

The project is mounted read-only with these exceptions. Changes go straight
to the scratch project and can survive a failed attempt.

| Activity | Writable project paths |
|---|---|
| Synthetic | `04_case/exports/` |
| Analysis | `04_case/log.md`, `04_case/findings.md`, `04_case/exports/` |
| Draft or fix | `05_report/` except `cited-files.sha256` |
| Independent review | `04_case/review.md` |
| Validation or finalization | None |

Individual file mounts must already exist. The launcher rejects symlinks,
hard-linked files, sockets and other special files anywhere in the scratch
project. The supervisor keeps `run.json` outside the mount.

The model can only call `write` for the assigned file. The full suite uses
temporary projects, local sockets and fixed Bash commands to check both
file tools and shell writes. It also tests forged events, manifest protection, symlink swaps,
network isolation, cancellation and cleanup. Without `KHADGA_SANDBOX_TEST=1`,
the namespace and socket tests are skipped. Live cases, model-directed shell
commands and live report release are still outside the scope of this build.

## Synthetic report release tests

The tests build a five-file report with one question, one finding and one
cited export from `S.1`. The normal `synthetic` command runs the item alone.
The separate `assess` command uses a shorter report for calibration.

| Outcome | Required checks | `04_case/REPORT_DONE` |
|---|---|---|
| `COMPLETE` | All applicable checks pass | Present |
| `COMPLETE_WITH_LIMITATIONS` | All mandatory checks pass and every blocked optional item is disclosed and independently reviewed | Present |
| `INCOMPLETE` | A mandatory check is unresolved, a gap is unaccounted for or approval is missing or stale | Absent |

The supervisor assigns each check its class. No memory image justifies a
recorded N/A. A failed plugin can leave a gap, while accounting for its
coverage remains mandatory. The fixture checks gap details in section 4.5
against the private record and their impact in sections 1.3 and 1.4.

Review covers the report, cited export and private check results. The
supervisor regenerates `05_report/cited-files.sha256`, verifies it and
records the decision in `run.json` before writing the marker. Its single
line holds the UTC date, release outcome and forensic verdict separated
by tabs. On restart, a valid decision can restore a missing marker. Changes
to reviewed inputs revoke approval and require fresh review.

The supervisor reserves each review or fix in the private record before
launch. A failed first review allows one fix and one fresh review. A failed
second review leaves the report `INCOMPLETE` without a marker. Restarting
the supervisor cannot grant another correction cycle. A restart after
approval rechecks the reviewed inputs and preserves the original release
date if the decision was already recorded.

The full suite above includes a Linux integration test with separate review
and finalization workers. Run just that test with

```sh
KHADGA_SANDBOX_TEST=1 go test -count=1 -run '^TestSandboxRelease$' ./internal/synthetic
```
