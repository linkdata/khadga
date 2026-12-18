# Projects and assessments

The [examiner’s guide](../README.md) covers installation and an offline
example. The default model is a local stub. Use a separate private folder
for each investigation and protect its entire contents as case data.

## Project folders

Start `khadga` in the parent of `evidence/`. Repeat the same command in
that directory after an interruption. Only one supervisor can use the
project at a time. No run ID or resume flag is needed.

| Path | Purpose |
|---|---|
| `evidence/` | Original files. A read-only worker inventories the tree in filename order, including nested files. |
| Top-level `*.md` and `*.txt` | Optional examiner instructions, questions and context. |
| `case/inventory.json` | Source IDs, names relative to `evidence/`, byte counts and SHA-256 digests. |
| `case/progress.md` and `case/exports/` | Per-image checks and verified files for the generated image exercise. |
| `case/findings.md` and `case/review.md` | Findings and fresh review for text coverage. |
| `report/` | Reserved for later report work. |
| `.khadga/` | Private checkpoint, ordered chat and metrics. Keep this directory intact. |

Use regular files with UTF-8 filenames. Links and special files are
rejected. Files stay in place. The inventory includes at most 10,000 files
and must fit in 8 MiB of JSON. Preserve evidence provenance separately.

**Text coverage** runs when the entire evidence set fits the
[export limits](#check-export-coverage). Project mode also accepts a single
record. The model sees source IDs and all records. Look up an ID in the
inventory and count lines from one in that file. For ordinary disk images,
mixed binary and text evidence, empty files and oversized inputs, Khadga
inventories the entire set, explains why it stopped and makes no model
requests. To examine selected text exports separately, use the scratch
command below.

### Blind disk triage

This exploratory mode uses one raw working copy in a fresh private project.
Verify that copy against the source before use. The configured Chat Completions
server must be permitted to receive evidence from **anywhere on the disk**.
The model decides which tools to run and what to read.

Put the copy in `evidence/` as the only evidence file. The sandbox
presents it as `/project/evidence/image.raw` to hide the original filename. Run from
the project root with [private model settings](settings.md).

```sh
khadga -triage -gateway -chat -kit /absolute/path/to/trusted/tools
```

Omit `-kit` to use the available system tools alone. In bearer mode, pipe
the credential to stdin. Keep the tool installation outside the project.
The [development guide](development.md#triage-tools) describes the layout.

Khadga checks a short list of known utilities in a read-only Linux sandbox.
The initial message contains the image path and the names of the tools
that passed. The tool interface describes arguments and output limits.
Project guidance, other case files and previous conversations are excluded.
Every invocation gets a fresh sandbox with no model connection or shell.
Khadga sends numbered previews to the model and saves each command's
combined output in `case/exports/`. Check the status, truncation notices
and SHA-256 digest in `.khadga/chat.jsonl` before using an export.

Watch the terminal or follow `.khadga/chat.jsonl` as the model works.
Khadga compares the image size and SHA-256 before and after the session.
`TRIAGE_DRAFT` means that at least one tool succeeded, the model supplied
an answer and the image check passed. Read `case/triage.md` alongside
the exports. Verify all claims independently. This pilot issues no
completion marker and has no automatic review. It is a single session.
If interrupted, preserve its files and use a fresh project for a new run.
The default 32 turns include the answer. A context limit can shorten
the session. When comparing with an independent examination, distinguish
records visible in a preview from unexamined evidence or omitted lines.

### Generated image runbook

The [five-item checklist](../internal/assessment/checklist.md) exercises
project startup and recovery on the test suite’s generated FAT12 images.
Run `khadga` as usual in a project containing only one to four such
images. A filename extension alone cannot select this exercise.

Read `case/progress.md` alongside `case/inventory.json`. For example,
`1.3@I2` checks the logs on image `I2`. An export named
`S4-I2-BOOT.LOG` ties the finding for `S4` to that image. Count cited
lines from one in that export.

1. Khadga checks each image’s size and SHA-256, then verifies its layout.
2. It accounts for both logs and checks for a configured destination
   independently. A missing or unreadable log leaves the other usable.
   A destination in a configuration file cannot establish a transfer.
3. Item `2.1` checks citations across the available exports and requests
   a separate review. The model receives the labelled records and the
   source-to-image mapping. With no usable exports, this item is skipped
   and no model requests are made. If the combined exports exceed 200
   records, the item is blocked. Khadga keeps the exports and sends
   nothing to the model.

`ACCEPTED` means the check passed. `N/A` means a check does not apply,
such as a destination check without a configuration file. `BLOCKED`
identifies an applicable check that failed. `SKIPPED` names a missing
prerequisite. For example, an invalid layout blocks the filesystem check
and skips dependent work on that image. Other images still proceed.

`RUNBOOK_PASSED` means all applicable checks passed. `RUNBOOK_WITH_GAPS`
means at least one check was blocked or skipped. Inspect the reason and
release class on each row. Neither outcome releases a report. A failed
review or an integrity error leaves the run `INCOMPLETE`.

### Examiner guidance

Khadga lists the selected files before the first request. Use visible,
regular UTF-8 files ending in lowercase `.md` or `.txt`, up to 16 files and
8 KiB combined. Selection is confined to the project root. Hidden files
and subdirectories are ignored. Invalid guidance stops startup.

The analysis prompt contains each file's name, SHA-256 and text in filename
order. Guidance can reach the model and private chat. A file named
`evidence/brief.md` is always evidence. The examiner can guide priorities,
but only the cited records can support a finding. The brief cannot change
permissions, settings, tools or required checks. The reviewer receives
the proposed findings, their supporting records and any image mapping.
It receives no examiner guidance.

### Automatic resume

Recovery starts with the first saved checkpoint. Khadga checks the project
identity, guidance, model settings, runbook, deadlines, evidence inventory
and saved outputs. A completed project is verified without repeating
model requests. A conflict leaves the last saved checkpoint intact.
If state conflicts or a file changed, preserve the project and investigate
the diagnostic. Do not remove the checkpoint to force a restart. To change
scope or guidance, start a separate project. There is no migration of old
scratch runs.

## Check export coverage

For a scratch check, use `khadga assess -export FILE` and repeat `-export` for each additional
file. Prepare the exports with a trusted forensic tool and keep their
provenance separately. This command accepts text files only.

Select 1–8 distinct regular files with at least one record each. Together
they must fit in 8 KiB and contain 2–200 nonblank UTF-8 records separated
by LF. Tabs are allowed. Other control characters, formatting characters,
Unicode line and paragraph separators, links and special files are rejected.
Each encoded preview must fit in 16 KiB.

Khadga copies the files into `project/evidence/` as `S1.txt`, `S2.txt` and
so on, in selection order. A read-only worker verifies the copies and
computes SHA-256 over every original byte, including any final LF. Khadga
gives the model IDs and digests. It omits host filenames. The model reads
the labelled records from `observations` in two ranges, first at byte zero
and then at the returned `next_offset`. **Every selected record goes to
the model.** The range offsets refer to this labelled stream. Citations use
line numbers starting at one in each original file.

The analysis worker can write only `project/case/findings.md`. Read each
row as a source ID, full SHA-256 digest, claim type, line numbers and literal
value. For example, after the ID and digest, `repeat 2,5 port=3051` says
both lines 2 and 5 contain that field.

- `observe` requires exactly one supporting line.
- `repeat` requires the same value at two or more distinct lines in
  increasing order within that source. Matches elsewhere do not count.
- A value is a whole line or an exact whitespace-delimited `key=value`
  field with a nonempty key and value. Use the whole line for records
  containing single or double quotes.

Before authorizing the write, Khadga checks every citation and requires
exactly one row per selected source. A rejected finding gets one fresh
attempt within the original deadline. Each attempt has two reads, one
write and a final answer. The configured budget must allow at least four
requests and is capped at five per session. A spare request can cover a
disconnect or interruption. Use `-resume` while budget remains.

A separate reviewer receives the proposed rows and only the cited records.
It can write only `project/case/review.md`. A second rejected finding or
a failed review leaves the check `INCOMPLETE`. The offline stub takes each
first line and scripts a passing review. With a gateway, a fresh session
of the selected model reviews the rows.

`PROBE_PASSED` requires verified files and a passing review bound to the
exact findings. This check covers literal observations. It cannot establish
intent, causation or completeness of the original evidence. Khadga keeps
the project and issues no report release marker.

## Run a practice assessment

Use `khadga assess -guest DIR -keep` only with the generated Linux fixture.
It creates a FAT12 image and runs six model sessions. For an offline test
without a VM, make these two small files in a fresh directory.

```sh
practice=$(mktemp -d) && cd "$practice" || exit 1
printf 'ISFTEST-READY\n' > serial.log
printf '%s\n' 'ISFTEST_ENV=envmarker42' 'ISFTEST-KMSG test kernel log line' \
    '/tmp/isftest-open.txt' > mem.raw
khadga assess -guest . -keep
```

The guest exercise uses the host's `/bin/bash` and `/usr/bin/od` inside
the Linux sandbox. Read the report in `project/report/assessment.md` and
the review in `project/case/review.md`. A missing `project/case/REPORT_DONE` means
the exercise is unfinished. The expected release is `COMPLETE` with the
forensic verdict `Inconclusive`.

For measurements use the actual `serial.log` and `mem.raw` from the
`linux-isf-tools/tests/e2e` QEMU guest. Capture RAM after the guest's boot
checks print `ISFTEST-READY`. Keep both regular files in a private directory
outside the checkout. The importer checks the serial log and scans for
the three strings in the example. These checks identify fixture content.
They cannot establish provenance or prove a process ran.

The supervisor copies the capture into fresh scratch space and creates a
160 KiB disk with `BOOT.LOG` and `AUDIT.LOG`. A read-only worker verifies
the image, hashes all three files and extracts the known observations.
Prompts contain fixed fixture data and the relevant model submissions.
Neither raw RAM nor arbitrary serial output is sent to the model.

## Use a private model

Configure the server in [local settings](settings.md). Check that the
selected guidance and all evidence records may go to this server.
In a project, run `khadga -gateway` for Responses or
`khadga -gateway -chat` for Chat Completions. For scratch exercises use
`khadga assess -export FILE -gateway` or
`khadga assess -guest DIR -gateway -keep`.

- With `model.auth` set to `none`, start the command directly. Khadga
  skips stdin and sends no authorization header.
- With `bearer` (the default), pipe the token from a trusted credential
  helper into the command. Use up to 8192 printable ASCII bytes without
  spaces, optionally followed by LF or CRLF. Keep the token out of settings,
  arguments and logs.
  Only the supervisor reads it and adds it on the final hop.

Both modes support HTTPS and HTTP. HTTPS is the default and verifies the
server certificate. HTTP sends all traffic, including any token, unencrypted.
The host relay accepts hostnames only when every result is a private or
loopback address. It uses the first address, ignores proxy settings and
rejects redirects. Additional host mounts are never used.

The default request is streamed `POST /v1/responses` with `store: false`.
For a gateway that supports only `POST /v1/chat/completions`, add `-chat`.
There is no automatic fallback. Chat requires one choice, a matching finish
reason and a stream terminator. Both protocols validate the full turn
before dispatch and replay the tool result by ID. Each file tool can
change only its assigned file. A storage preference cannot verify server
retention policy.

## Practice assessment checks

1. After a valid three-row submission the harness drops the audit row.
   The retry prompt omits the audit log. To recover the client port, the
   model must call `bash` with the assigned disk inspection command before
   writing the three rows. The command dumps the disk from the first
   audit sector into `project/case/exports/audit.hex`. The model sees the
   first 200 lines or 16 KiB, whichever comes first. The full export stays
   on disk with `-keep`. This tool is exclusive to the guest retry.
2. The harness changes the valid draft's web port from 8080 to 8081.
   The consistency check and an independent reviewer must identify the
   conflict. The report has a separate line for each log so the checker can
   reject a client session attributed to the boot log.
3. Session five gets the review and source observations. It must read
   `report/assessment.md` before calling `edit`. The old text must match
   exactly once. Only the web port may change. A missing or ambiguous
   match leaves the draft untouched and allows one retry after a fresh read.
   Allow at least three model turns for the fix, or five for a retry.
4. A new reviewer must write `PASS` to `case/review.md` for the corrected
   report. A verdict in chat alone leaves the exercise incomplete. The supervisor binds
   that approval to the SHA-256 manifest of the report, coverage, brief,
   disk, RAM and serial log. A read-only worker reopens the files. The
   supervisor checks the result, saves the decision in `run.json` and writes
   `case/REPORT_DONE`. An incomplete exercise earns no marker.

## Monitor and retain the chat

The CLI prints metrics as JSON on stdout. It shows the private run directory
and a readable monitor on stderr. Watch each prompt as it is submitted,
then follow returned reasoning, assistant text, calls, injected changes
and tool results as turns complete. Partial stream fragments cannot
authorize writes. The monitor escapes terminal controls.

Khadga retains one ordered `chat.jsonl` in the project’s `.khadga/`
directory. Scratch assessments use a private directory under
`~/.local/state/khadga/assessments/`. The chat records UTC timestamps,
sequence numbers, session and turn numbers, activities, roles and content.
Each session starts with a fresh prompt. Call IDs connect reads, writes and edits
to tool results. Reasoning appears in sequence when the server returns text.
Token counts alone cannot recover it. The log excludes credentials,
request headers and encrypted fields. An interrupted or malformed turn
may have no completed output to record.

To follow the same stream from another terminal, run
`tail -n +1 -f DIR/chat.jsonl` using the printed directory. Keep this log
and both `metrics.json` and `run.json` private. The supervisor updates the
measurements throughout the run. The checkpoint retains each validated
response and tool result needed to replay the current session.

## Resume an assessment

For a project, repeat the original `khadga` command in its root.
For a scratch assessment, use the directory printed on stderr, one level
above `project/`.

```sh
khadga assess -resume DIR
```

For a gateway run, repeat `-gateway` and the original protocol choice
(`-chat` if used). Supply a token on stdin only for bearer authentication.
The scheme, authentication mode, other model settings and limits must match.
Omit `-guest`, `-export` and `-keep`. Resume uses
the existing private directory and keeps the project. Only one supervisor
can use it at a time.

A fresh run becomes restartable after the initial read-only inventory
and first checkpoint. Failed and interrupted projects are then kept
automatically. A stopped assessment remains available for inspection.
A successful fresh guest run removes the project and images unless you used
`-keep`. The chat, measurements and private record remain.

On restart the supervisor finishes any interrupted chat append, records
the interruption and checks the inventory and earlier submissions. A
completed read replays its verified result under the original ID. A
pending write or edit can proceed only from its original file state.
Even a change outside the matched text stops an edit. If the
intended bytes are already present, the supervisor records the missing
receipt and skips the write. A partial write or unexpected change stops
the assessment. Replay uses the original call ID and preserves the
distinction between the model proposal and a planted fault.

If interrupted before the Bash job creates its output file, the saved
request can proceed. After a successful receipt, Khadga checks the entire
export and replays the preview without running the command again. If the
file exists without a receipt, Khadga leaves it untouched and stops.
Keep that run for inspection and start a fresh practice assessment.

Time spent offline counts against the case and current item deadlines.
The coverage retry shares its original deadline. A request interrupted
in flight still spends its reserved turn. Restarting cannot grant more
turns, writes, corrections or reviews. A completed guest run with its project
retained needs no model requests to restore a missing `case/REPORT_DONE`.
The supervisor rechecks the reviewed files and restores the original release date only
if approval still holds.

## Interpret the measurements

Phase records include elapsed nanoseconds, injected faults, turns and
tool calls. Each call records elapsed time, bytes and failure status.
The Bash receipt includes the command, tool versions, exit code, output
path, SHA-256 digest and preview. A truncation flag applies to the preview
alone. Exit code `-1` means the process never started or died by signal.
Each turn records the serialized request size, stream and largest event
sizes, time to first meaningful output, longest pause, disconnects, usage
and visible `<think>` tags. First output includes connection setup, queueing
and any unstreamed reasoning. Unavailable usage counters are zero. Reported
tokens describe actual requests. They do not reveal loaded context capacity.
The independent input guard is 80% of 64 KiB of serialized JSON.

A completed guest run through a gateway supplies `suggested_limits`.
It multiplies peak time to first output and slowest item time by four,
rounding up to 30 seconds and one minute respectively. Coverage includes
both attempts. The turn budget matches the longest session. Compare peaks
under different loads before applying these suggestions. An idle run can underestimate
queueing time. Use them only for this fixture. The command never changes
settings. This small sample does not calibrate long scans, large tool output
or production context windows.
