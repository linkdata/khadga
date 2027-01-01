# Development and tests

See [host setup](host-setup.md) for packages and installation,
the [examiner’s guide](../README.md) for image investigations and the
[practice assessment](go-assessment.md#run-a-practice-assessment) for the six-session exercise.
Use the [settings reference](settings.md) to test custom limits.

## Build and run the test suite

Khadga supports **Linux only** on amd64 and arm64. The `synthetic` command
runs item `S.1` using a scratch project and a local stub model. By default
it reads no host settings. It uses no case data or credentials.

Use [Go 1.27.3](go-sbom.md) to build and test offline. Cache tests use
temporary directories and simulated API responses. To run the CLI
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

For [disk images, memory captures and supporting files](go-assessment.md#blind-disk-and-memory-triage),
Khadga probes [known commands](../internal/assessment/triage_command.go)
in the analysis sandbox without mounting evidence or project files.
Before hashing evidence, it prints how many commands passed out of all
those checked and gives the model the list of available commands. A successful
probe does not guarantee support for a filesystem or plugin. Bash is
required. The model can use any installed utility on the sandbox's
`PATH`, including tools outside the discovery list. In the shell,
`python` resolves to `python3` when available.
Never execute code recovered from evidence.

The optional [`sandbox.kit`](settings.md#forensic-tool-kit) setting selects
a dedicated trusted directory outside the project. `-kit DIR` overrides
that path. Keep credentials, private configuration and case data out of
the kit. Khadga mounts these components read-only when present.

| Under `DIR` | Available in the worker |
|---|---|
| `venv/lib` | Dissect in `/opt/venv/lib` for `target-info`, `target-query`, `target-fs` and `target-reg` |
| `volatility3/lib` | `/opt/volatility3/lib` for Volatility 3 (`vol`, offline by default) and `vmlinux-to-elf` when installed |
| `root/usr/bin`, `root/usr/lib` | Sleuth Kit binaries and libraries in `/opt/kit/bin` and `/opt/kit/lib` |
| `linux-isf/scripts`, `linux-isf/tests/validate_isf.py`, `linux-isf/bin/dwarf2json`, `linux-isf/root/usr`, `linux-isf/source` | Linux symbol tools and offline source under `/opt/isf/` with the same relative paths |
| `symbols/` | Prepared symbols in `/opt/symbols/`, automatically included in the kit's `vol` search path |

Each Python environment needs a `bin/python3` pointing to an interpreter
with its standard library under the same prefix in `lib/`. Both must
resolve to the same interpreter when installed together. The worker sees
the host Python at `/usr/bin/python3` or a dedicated kit runtime at
`/opt/python/bin/python3`. For Linux symbol preparation with
`ksrc_build.py`, `isf_merge.py` and `check_candidate.py`, see
`$ISF_TOOLS/scripts/GUIDE.md` inside the worker when installed.

The checkpoint stores command names and a fingerprint of the tools and
mounted kit, including sources. An interrupted investigation requires
the same effective kit path and fingerprint. Khadga reports added or
missing commands and flags fingerprint changes even when names match.
Keep the host environment stable too. The fingerprint cannot cover
every OS dependency or command invoked by a script.

### Triage commands and exports

The triage analyst calls `run` with a single `command` string.
Khadga passes it as one script to `bash -o pipefail -c --` inside the
sandbox. The model can call it once per turn with up to 1 MiB of JSON.
Linux limits the script to 32 pages including the terminating NUL.
Khadga returns a tool error for oversized commands so the model can
split a write across calls.
Each call starts in `/work`, the only writable
directory that persists across calls. Use absolute paths to read the
files at `/project/evidence/S1`, `/project/evidence/S2` and so on,
committed outputs in
`/project/case/exports/` and critiques in `/project/case/reviews/`.
The worker's read-only `/project/case/exports.tsv` lists each output's
status and size. The private checkpoint retains each export's SHA-256
digest for verification.
For example, this call counts lines in the first export.

```json
{"command":"wc -l < /project/case/exports/turn-001.out"}
```

An ordinary repeat runs again because `/work` can change. A nonempty
`match` or `start` greater than one can reuse the latest successful
export for the identical command string. These options select output
lines and are never passed to Bash.

Tool discovery has 15 minutes. Each `run` defaults to 15 minutes.
The optional `timeout` takes 1 to 14,400 whole seconds for that call.
For example, `{"command":"mmls /project/evidence/S1","timeout":60}`
allows one minute for the entire Bash script. The supervisor records
the selected timeout in the receipt. A timeout produces a failed export.
Check for partial files in `/work` before retrying. Combined stdout and
stderr are limited to 128 MiB.
The supervisor captures and hashes the original bytes outside the sandbox.
Each `run` display gets up to 10% of the full model window. If less
space remains before [compaction](settings.md#triage-context-windows),
Khadga reduces the page to fit, reserving at least 256 tokens for the
receipt. The 16 MiB request ceiling still applies.
Khadga saves the display budget for replay. A new page of the same
export gets a new budget. Continue at the indicated line with `start`,
filter with `match` or process the export directly in a new command.

Tools get pipes, `TERM=dumb` and `NO_COLOR=1`. Previews strip ANSI styling
before filtering, escape other terminal controls and mark binary lines.
A single oversized line may appear clipped for diagnosis. Regex filters
skip individual lines of 1 MiB or longer. The full export stays available.
A header such as `complete lines=1-3,5` describes the display. Command
status and guide access are recorded separately. The skill treats failed
output as a lead and asks for a successful evidence read to confirm the
observation. Reprinting an export or a note cannot verify the claim.

### Investigation skill

Blind triage opens with the neutral source paths, available programs,
the [target survey](../skills/dfir-investigation/steps/targets.md) and its
checklist. The analyst gets `run` and `review`. A text reply commits a
`handoff` event and ends the survey. Khadga records the assignment in
the checkpoint so that a restart or compaction during the survey keeps
the survey instructions. The handoff opens a fresh
[investigation session](../skills/dfir-investigation/SKILL.md) with
access to the working files, exports and reviews. Only the private log
retains the survey conversation. An explicit `-brief` starts directly
with the investigator. An examiner's interim request enables submission
even during the survey.

The method adapts [Cloudflare’s unit review](https://github.com/cloudflare/security-audit-skill/blob/main/skills/security-audit/UNIT-REVIEW.md)
to forensic questions. The investigator decides how to divide the work,
which leads to pursue and when to seek a critique. It uses `run` for
commands, `assign` for one [checklist item](../skills/dfir-investigation/steps/item.md)
or [finding](../skills/dfir-investigation/steps/finding.md),
`review` for a fresh critic and `submit_report` for the finished file.

Only the lead in a blind investigation has `assign`. A writing assignment
uses the same shared workspace as a collection assignment. The lead
attaches the resulting file to a separate `review` call. The skill
guides the sequence and the model chooses the findings and filenames.
Khadga suspends the lead while a fresh session handles the question on the
same model. The investigator has `run` and the shared workspace.
Its opening prompt excludes the lead's history and standing questions.
Its text reply is checkpointed and returned to the lead as a tool
result with the new export range. If the reply exceeds the available
space, the lead gets the locator and the full reply stays in the chat.
An interim request returns control to the lead at the next model
request boundary. `TestTriageSerialAssignments` exercises both sessions
across compaction and interruption.

The [procedure](../skills/dfir-investigation/steps) and
[reference guides](../skills/dfir-investigation/references) are available
on demand. For example, call `run` with
`{"command":"cat /skills/dfir-investigation/references/survey.md"}`.
The [Windows guide](../skills/dfir-investigation/references/windows.md)
links to [session analysis](../skills/dfir-investigation/references/windows-sessions.md)
and [file history](../skills/dfir-investigation/references/windows-files.md).
Name the full sandbox path to each new guide in the instructions that
lead to it. `TestSandboxDFIRGuides` checks reachability offline and
verifies read-only delivery across a restart in the Linux sandbox.
The investigator can also consult `/skills/findings-report/SKILL.md` and
`/skills/findings-report/report-template.md`. Both skills are embedded,
mounted read-only on request and covered by the run identity.

Khadga seeds `/work/progress.md` once. The investigator can edit it,
keep notes by topic and start a draft at any point. Files in `/work`
carry context across sessions. Khadga never schedules tasks from them.
The supervisor renders `case/progress.md` from the checkpoint, including
the active role, context use, commands and review links.

The investigator writes the report in sections and calls `submit_report`
with a file under `/work`. Khadga checks the path like a review attachment
and commits a snapshot before publishing `case/triage.md`. A later edit to
the working file cannot change the submitted draft. A direct text answer
from the lead or a focused investigator also ends triage. Text is never interpreted
as a file path.
The automated draft requires examiner review. The separate
[generated report exercise](go-assessment.md#full-report-exercise)
has its own report checks and release marker.

### Automatic context compaction and recovery

A complete, uniquely identified call with an unknown function or bad
arguments gets a tool error. The analyst can retry. No command runs
and no export is created. Incomplete streams authorize no action.

After a command or critic lookup, Khadga adds an estimate for the new result to the
provider's reported input and output tokens. Without usable counts it
[estimates the serialized request](../internal/assessment/triage_context.go).
Compare the `request` events in `.khadga/chat.jsonl` with reported usage
in `.khadga/metrics.json`.

At `context_tokens × handoff_percent / 100` (32,768 tokens by default),
Khadga asks the analyst for a short working note with tools disabled.
It can compact earlier to leave reply space or avoid sending a serialized
request over 16 MiB. The opening prompt can exceed the soft threshold. See
[triage context windows](settings.md#triage-context-windows).

Chat Completions limits each server-sent event to 1 MiB. The 16 MiB
reply budget covers decoded text, returned reasoning, tool name, call
ID and arguments together. Repeated identifiers count once. The
per-turn `stream_bytes` metric includes all framing and keepalives.
Only new output resets the inactivity timer. The limits section in
metrics records the decoded budget as `chat_content_bytes`.

A compaction keeps the current assignment.
The session number identifies the active conversation. Each compaction
opens a new analyst session. Reviews and assignments get their own session numbers,
then control returns to the previous analyst session. Resuming a checkpoint
can continue the same session.

Khadga includes the progress index, working note and latest exchange
as space permits, up to 8 KiB each. For large results it can include
an export path and starting line or the saved review path. If a new
note is unusable, it labels any previous note it includes as possibly
outdated. Inspect `compaction` events
for omissions. The private chat retains complete replies. Investigation
has no cumulative turn, session or time limit.

The checkpoint records request reservations, command intents and results.
An interrupted run verifies the original project and inputs before
continuing the pending action. A completed or stopped run verifies the
saved files locally without loading settings, rechecking evidence or
tools, or calling the model. Both paths can repair an interrupted chat
append or status update and restore missing committed review files.
Conflicting edits require inspection. Protect the project directory.
Checksums alone cannot authenticate a checkpoint against someone able
to replace the entire record.

### Explicit review requests

An investigator can request a [critique](go-assessment.md#critiques-and-the-draft)
with a question and optionally one file. For example,

```json
{"question":"Does the session record establish direction?","file":"/work/logons.md"}
```

Khadga snapshots a readable, nonempty regular UTF-8 file under `/work`
without following links. The question and snapshot must fit the
reviewer's context and request limit. The investigator can retry an
oversized submission with a smaller excerpt.

The investigator waits while a fresh [critic](../skills/dfir-investigation/steps/critic.md)
examines the submission. Its only tool, `read_record`, lists saved
command outputs with `{}` or selects lines with a request such as
`{"file":"turn-001.out","start":4,"match":"user"}`. The critic can
check lines the investigator never displayed, including partial output
from failed commands. It has no shell or direct access to `/work`.

When Khadga accepts a review, it freezes the attachment and the notes.
The critic can search them with `{"file":"attachment","match":"^### F"}`
and `{"file":"progress.md"}` using the same line ranges and filters.
Attachment line 1 is the start of the submitted file. The critic can
also use its exact path relative to `/work`, with or without the
`/work/` prefix. Notes and existing export names take precedence.
The checkpoint stores the file's name and the byte length of its text
at the end of the request. A restart needs no live file or second copy.
The chat preserves the lines the critic read.

When the review window fills, Khadga requests a final answer. If the last
lookup makes that request too large, it omits that exchange and keeps
earlier lookups. If it was the only lookup, the critic has just the
original submission. The monitor and chat show the closing instruction
and any omission.

The checkpoint preserves the suspended investigator, review request
and completed lookups. A committed reply survives interruption before
delivery. The investigator can read `/project/case/reviews/N.request.md`
and `N.reply.md`. The tool returns the reply and its path, or just a
reference if the reply is too large. Khadga leaves the text unparsed.
The skill guides follow-up and revisions. See [settings](settings.md)
for reviewer selection.

The supervisor checks for an empty regular file named `.khadga/report-now`
before each analyst request. This location is outside the worker mounts.
The fixed user instruction goes into that request and the private chat.
It leaves tool use available for reading notes and submitting the draft.
It stays out of critic requests and compaction summaries.

### Triage tests

Run the scripted tests with a loopback server and generated data.

```sh
go test ./internal/assessment -run '^Test(DFIR|Triage|Critic)'
```

For isolated commands on generated data, set `KHADGA_SANDBOX_TEST=1`
and run the full suite above. Set
`KHADGA_TEST_KIT` to the absolute kit path for optional tool tests.
With the kernel source mirror and build tools installed, run the
optional offline build separately. It checks one object's donor types
before the worker discards its build directory.

```sh
KHADGA_SANDBOX_TEST=1 KHADGA_TEST_KIT=/absolute/path/to/trusted/tools \
  KHADGA_TEST_KERNEL_TAG=v4.9.337 go test -count=1 -timeout=15m \
  -run '^TestSandboxTriageKernelBuild$' ./internal/assessment
```

These tests need no private model settings.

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
(tested with 0.11.1). The kernel must support network namespace cookies, seccomp and
`close_range` with `CLOSE_RANGE_CLOEXEC` for triage. The worker checks
its privileges, network namespace, descriptors and mount permissions
before starting work. A failed isolation check stops the run. There is no unsandboxed fallback.

Each worker gets a private home, temporary directories and loopback network.
Only model sessions receive a relay socket. Running `khadga` selects the
configured Chat Completions server. `khadga practice` and `khadga assess`
use a loopback stub unless given `-gateway`. The loader separates
`model.token` from the settings used for worker tasks and checkpoint
identity. Each relay permits one fixed path. The
[gateway tests](../internal/sandbox/gateway_test.go) exercise both paths
over HTTP and HTTPS with and without bearer authentication. They check
server names, redirects and removal of worker-supplied headers. Separate pipes carry
the task and bounded worker results. The supervisor owns the acceptance
decision. A worker cannot mark an item complete.

Project mode never mounts the project root. Each blind triage command
gets a fresh offline worker without procfs or a model relay. A seccomp filter
blocks mount enumeration that could reveal original paths. Each command
binds the inventoried files individually under their source IDs. Before
dispatch the supervisor matches each pinned file’s device, inode, size
and change time to the metadata recorded during hashing. Only the paths,
sizes, IDs and hashes go into `case/inventory.json`. The inputs,
committed exports and saved review files are read-only. The worker mounts
`.khadga/work/` at `/work` for read and write access across calls,
sessions and reboots. Protect these files as sensitive and untrusted.
Trace observations to the original records. Never execute recovered code.

Each command gets fresh `/tmp` and home directories under a
private directory (mode `0700`) in host `/var/tmp`. The supervisor removes
it on normal exit. An abrupt shutdown can leave sensitive temporary
files behind. There are no CPU, memory or disk quotas.

For generated image and text projects the validation worker sees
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

The full suite uses temporary projects and local sockets to check
file tools, Python scripts and Bash pipelines. It also tests forged
events, manifest protection, symlink swaps, network isolation,
cancellation and cleanup. Without `KHADGA_SANDBOX_TEST=1`,
the namespace and socket tests are skipped. Only blind triage offers
general shell access. The generated guest retry still permits one fixed command.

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
The separate `assess -guest` command uses a shorter report for calibration.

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

### Full examination report

The [generated report exercise](go-assessment.md#full-report-exercise)
runs the embedded Markdown skill and template in the Go supervisor.
A model session returns text and has no tools or access to the project.
The supervisor saves the bytes before publishing each version. The
request includes the fixed brief, verified observations and trusted
scope. Model settings and the embedded instructions are bound to the
private record. Each version has its own draft, review and SHA-256
manifest. A correction starts from the first report and specific
feedback. The next reviewer sees both reports as amendment history
and judges the revised one against the original evidence.

Go checks the template structure, question rows, finding IDs, six
verbatim source bullets and gap references. The reviewer judges
what those observations establish. After a pass, a separate read-only
Linux worker reopens the manifest and cited files with no model relay.
A release decision precedes the exercise marker. Only the examiner
can authorize a report.

```sh
go test ./internal/assessment -run 'Test(Report|FullReport)'
KHADGA_SANDBOX_TEST=1 go test ./cmd/khadga ./internal/assessment -run 'TestSandbox(Full)?Report'
```

The tests cover all three release outcomes, including a narrower
scope with no blocked work. They use generated data, a scripted
writer or a loopback server and require no private model settings.
