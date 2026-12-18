# Development and tests

See the [examiner’s guide](../README.md) for text exports and the
[practice assessment](go-assessment.md#run-a-practice-assessment) for the six-session exercise.
Use the [settings reference](settings.md) to test custom limits.

## Build and run the test suite

Khadga supports **Linux only** on amd64 and arm64. The `synthetic` command
runs item `S.1` using a scratch project and a local stub model. By default
it reads no host settings. It uses no case data or credentials.

Use [Go 1.27.3](go-sbom.md) to build and test offline. To run the CLI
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

## Triage tools

The [blind triage pilot](go-assessment.md#blind-disk-triage) checks
the [candidate list](../internal/assessment/triage_command.go) before
offering a command to the model. The same read-only mounts and executable
selection apply during discovery and execution. Khadga checks startup
using help, version output or a file identification test. A successful
probe cannot guarantee support for a particular filesystem or plugin.

System commands come from `/usr/bin`. An optional trusted directory
can supply either or both of the following.

- Dissect in `venv/lib` with `venv/bin/python3` linked to an interpreter
  that has its standard library under the same prefix in `lib/`.
- Sleuth Kit utilities in `root/usr/bin` with libraries in `root/usr/lib`
  or its architecture-specific Linux subdirectory.

Use a dedicated environment without case data, keys or private configuration.
Only the selected executable and library trees are mounted. Commands
receive literal argument vectors. The supervisor handles the gateway
and retains stdout and stderr together outside the tool sandbox.

Set `KHADGA_TEST_KIT` to the absolute path of this installation with
`KHADGA_SANDBOX_TEST=1` to exercise the optional tools on generated data.
The gateway tests use a local stub. The pilot caps each export at 128 MiB
and each preview at 40 lines or 1,350 bytes of text. Tool processes get
pipes, `TERM=dumb` and `NO_COLOR=1`. Some tools still emit colors. Previews strip ANSI
styling before filtering, escape other terminal controls in text and mark
binary lines. The export and its hash cover the original bytes. Regular expressions
skip lines exceeding the 64 KiB scan buffer and report the skipped count.
Tool failures and partial output are marked in the transcript. A subsequent
request with a different filter or starting line runs the command again.
The model gets a single session. It can submit one command per turn,
with at most 4 KiB of JSON arguments. The last turn requests text only.
Khadga also asks for the answer early when the serialized history nears
the request limit. These limits are experimental.

## Test one runbook item

The stub fragments a Responses `write` call. After `response.completed` the
worker validates the entire turn, creates `case/exports/synthetic.txt`
once and returns the result with the original call ID. A separate read-only
worker inspects the export. The supervisor checks the file and digest against
the expected result before marking the item complete in `case/progress.md`.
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
then regenerates `project/case/progress.md`. A clean restart of accepted or
blocked work makes no model requests. An interrupted attempt with no write
intent and no export can use the remaining retry within the original deadline.
An uncertain write leaves the run `PAUSED` for inspection, even if the file
looks complete. A changed or missing accepted export invalidates acceptance
and leaves the run `STOPPED`. Neither condition triggers another write.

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
stopped cases cannot release a report or keep `case/REPORT_DONE`.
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
The [six-session assessment](go-assessment.md#practice-assessment-checks)
allows one submission per session. The coverage retry also requires one
command before submission. The fix session offers only
`read` and `edit`. It allows two read/edit pairs under one deadline.
The [export check](go-assessment.md#check-export-coverage) allows two reads
and one write per analysis attempt. One correction shares the original
deadline. The fresh review allows one write. Each session has at most five
model requests.
Both record server-reported token counts when available.
The byte budget is independent of model-specific token capacity.

Case expiry pauses the run. Use `synthetic -no-case-deadline` on a new run
or add the flag to `synthetic -resume DIR` to disable only the case clock.
The choice persists. An expired item gets no extra time.

### Bounded Bash exercise

The [guest retry](../internal/assessment/bash.go) grants one literal command
to inspect the generated disk from the start of `AUDIT.LOG`.

```sh
/usr/bin/od -Ax -tx1z -v -j 4096 evidence/disk.img
```

The worker and supervisor validate the complete call before execution.
The worker waits for the recorded intent, creates `case/exports/audit.hex`
exclusively and runs the trusted command via Bash without startup files.
The model cannot choose a different command, output path or deadline.
The [job runner](../internal/agent/job_linux.go) terminates the process
group, drains pipes and reaps children on exit or cancellation.

The worker streams combined stdout and stderr to disk and hashes the
full stream. The provisional preview limits leave the saved output
uncapped. The supervisor checks the returned preview and digest against
the generated disk, then reopens and hashes the full export after the
worker exits. The [restart tests](../internal/assessment/recovery_test.go)
cover a changed command, a forged preview, an incomplete export and
changes beyond the preview. Only a verified receipt can be replayed.

## Linux sandbox

The supervisor launches the same binary under bubblewrap for every attempt
and independent check. The launcher expects a merged `/usr` layout and
bubblewrap with descriptor-based bind mounts and `--disable-userns`
(tested with 0.11.1). The worker checks its privileges, network namespace,
descriptors and mount permissions before starting work. A failed isolation
check stops the run. There is no unsandboxed fallback.

Each worker gets a private home, temporary directories and loopback network.
Only model sessions receive a relay socket. The default route forwards
`POST /v1/responses` to a loopback stub. Only an explicit `-gateway` can select
an upstream server. Each relay permits one fixed path. The
[gateway tests](../internal/sandbox/gateway_test.go) exercise both paths
over HTTP and HTTPS with and without bearer authentication. They check
server names, redirects and removal of worker-supplied headers. Separate pipes carry
the task and bounded worker results. The supervisor owns the acceptance
decision. A worker cannot mark an item complete.

Project mode never mounts the project root. The validation worker sees
only read-only `evidence/`. The analysis worker also gets a writable
`case/findings.md`. The reviewer gets only `case/review.md`, with the
cited records in its prompt. The supervisor reads guidance, locks the
project, owns the inventory, image exports and progress file, and keeps
`.khadga/` out of every mount.

Scratch exercises mount the scratch tree read-only with these exceptions.
Writes go directly to the assigned paths and can survive a failed attempt.

| Activity | Writable project paths |
|---|---|
| Synthetic | `case/exports/` |
| Export check | `case/findings.md` |
| Analysis | `case/log.md`, `case/findings.md`, `case/exports/` |
| Draft or fix | `report/` except `cited-files.sha256` |
| Independent review | `case/review.md` |
| Validation or finalization | None |

Individual file mounts must already exist. The launcher rejects symlinks,
hard-linked files, sockets and other special files anywhere in the scratch
project. The supervisor keeps `run.json` outside the mount.

The model can change only the assigned file. During a guest fix the
worker reads the entire draft (at most 16 KiB). The worker and supervisor
independently check the unique byte match, including overlapping matches,
and verify that only the reviewed port changes. Before writing, the worker
compares the open file with the entire draft it read. On restart, a partial
edit stops the run and an already applied edit recovers its receipt.

Export analysis also offers
`read` on one labelled stream built from the selected sources. Review
receives only the rows and their supporting records. The supervisor binds
each session to its prompt digest before the first request. The tests exercise
both protocols with split
arguments, reasoning replay, duplicate IDs and a disconnect after an accepted
call. The supervisor checks each result and journals the full exchange before
the next request. Restart rebuilds the same history without repeating calls.

The full suite uses
temporary projects, local sockets and fixed Bash commands to check both
file tools and shell writes. It also tests forged events, manifest protection, symlink swaps,
network isolation, cancellation and cleanup. Without `KHADGA_SANDBOX_TEST=1`,
the namespace and socket tests are skipped. General shell access, live
cases and live report release remain outside the scope of this build.

## Generated image tests

Run the [project runbook tests](../internal/assessment/runbook_integration_test.go)
with a loopback stub and temporary images on Linux.

```sh
KHADGA_SANDBOX_TEST=1 go test -count=1 -run '^TestSandboxImageRunbook' ./internal/assessment
```

The binary embeds a [single checklist](../internal/assessment/checklist.md).
The [Go definitions](../internal/assessment/checklist.go) assign prerequisites,
applicability, checks, instructions, outputs and release classes. Changing
the checklist, a definition or its instructions changes the project revision.
Project guidance cannot replace them.

The worker recognizes only the generated 160 KiB FAT12 layout and verifies
both allocation tables, directory entries, file contents and unused space
by rebuilding the image. Each of the three allowed files fits one 512-byte
cluster. Up to twelve text exports use the existing two-read protocol and
200-record limit. The supervisor checks the plan and records all deterministic
results before the first model request. It rechecks original images, including
blocked ones, on restart. The tests interrupt coverage, verify that receipts
survive and reject changes to the checklist, exports, evidence and progress.

## Synthetic report release tests

The tests build a five-file report with one question, one finding and one
cited export from `S.1`. The normal `synthetic` command runs the item alone.
The separate `assess` command uses a shorter report for calibration.

| Outcome | Required checks | `case/REPORT_DONE` |
|---|---|---|
| `COMPLETE` | All applicable checks pass | Present |
| `COMPLETE_WITH_LIMITATIONS` | All mandatory checks pass and every blocked optional item is disclosed and independently reviewed | Present |
| `INCOMPLETE` | A mandatory check is unresolved, a gap is unaccounted for or approval is missing or stale | Absent |

The supervisor assigns each check its class. A missing memory image can justify a
recorded N/A for memory-specific checks. A failed plugin can leave a gap, while accounting for its
coverage remains mandatory. The fixture checks gap details in section 4.5
against the private record and their impact in sections 1.3 and 1.4.

Review covers the report, cited export and private check results. The
supervisor regenerates `report/cited-files.sha256`, verifies it and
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
