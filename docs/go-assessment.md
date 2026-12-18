# Assessments and export checks

The [examiner’s guide](../README.md) covers installation and an offline
example. Both exercises use the same sandbox and restart checks. Each run
has its own private logs. Both use a local stub unless you select a gateway.

## Check one export

Use `khadga assess -export FILE` for one selected text export. Prepare it
with a trusted forensic tool and keep its provenance separately. Khadga
copies only the selected file. It cannot open a disk image directly.
Use 2–200 nonblank UTF-8 lines separated by LF, at most 8 KiB in total.
Tabs are allowed. Control and formatting characters, links and special files
are rejected. Each encoded result must fit the 16 KiB preview limit.

A read-only worker inventories the private copy and computes its SHA-256.
The model sees the fixed name `evidence/observations.txt`. It reads from byte
zero, follows the returned `next_offset` and writes one finding. The two
ranges split at a line boundary. The first result has `truncated` set.
Together the results reveal **the entire export** to the model. Select the
records and fields accordingly.

Only `04_case/findings.md` is writable. Khadga checks the source, both range
offsets and one exact whole line from each range before allowing the write.
It requires a finding and a limitation, then checks the saved file and the
source against the private record. `PROBE_PASSED` means these checks passed.
Verify any inference yourself. A quote can be accurate while the conclusion
goes beyond it. This exercise has no independent review or release marker.

The project is retained automatically. One session has three serial calls
and up to five requests. Four requests are required, including the final
answer. A fifth can cover a request lost to an interruption or disconnect.
A lower configured turn limit still applies. Fewer than four turns prevents
startup. After a disconnect, resume explicitly while budget remains.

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

Read the report in `project/05_report/assessment.md` and the review in
`project/04_case/review.md`. A missing `project/04_case/REPORT_DONE` means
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

Get operator approval before using a shared model server. Set the private
[local settings](settings.md) to the HTTPS host, port and
model ID. Pipe a bearer token from a trusted credential helper into
`khadga assess -export FILE -gateway` or
`khadga assess -guest DIR -gateway -keep`. Keep credentials out of command
arguments, source files and logs. Only the supervisor reads the token.
The host relay pins a private or loopback address, verifies the server
certificate and adds authorization on the final hop. It ignores proxy
settings and rejects redirects. Additional host mounts are never used.

The default request is streamed `POST /v1/responses` with `store: false`.
For a gateway that supports only `POST /v1/chat/completions`, add `-chat`.
There is no automatic fallback. Chat requires one choice, a matching finish
reason and a stream terminator. Both protocols validate the full turn
before dispatch and replay the tool result by ID. The model can write
only the one assigned file. A storage preference cannot verify server
retention policy.

## Practice assessment checks

1. After a valid three-row submission the harness drops the audit row.
   The coverage check must detect the omission. A new attempt must supply
   all rows within the original item deadline.
2. The harness changes the valid draft's web port from 8080 to 8081.
   The consistency check and an independent reviewer must identify the
   conflict. The report has a separate line for each log so the checker can
   reject a client session attributed to the boot log. A fresh fix session
   gets the review and the verified coverage.
3. A new reviewer must approve the corrected report. The supervisor binds
   that approval to the SHA-256 manifest of the report, coverage, brief,
   disk, RAM and serial log. A read-only worker reopens the files. The
   supervisor checks the result, saves the decision in `run.json` and writes
   `04_case/REPORT_DONE`. An incomplete exercise earns no marker.

## Monitor and retain the chat

The CLI prints metrics as JSON on stdout. It shows the private run directory
and a readable monitor on stderr. Watch each prompt as it is submitted,
then follow returned reasoning, assistant text, calls, injected changes
and tool results as turns complete. Partial stream fragments cannot
authorize writes. The monitor escapes terminal controls.

Khadga retains a single ordered `chat.jsonl` in a fresh private directory
under `~/.local/state/khadga/assessments/`. It records UTC timestamps,
sequence numbers, session and turn numbers, activities, roles and content.
Each session starts with a fresh prompt. Call IDs connect reads and writes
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

Use the directory printed on stderr, one level above `project/`.

```sh
khadga assess -resume DIR
```

For a gateway run, repeat `-gateway` and the original protocol choice
(`-chat` if used). Supply a fresh credential on stdin. The model settings
and limits must match. Omit `-guest`, `-export` and `-keep`. Resume uses
the existing private directory and keeps the project. Only one supervisor can use it
at a time.

A fresh run becomes restartable after the initial read-only inventory
and first checkpoint. Failed and interrupted projects are then kept
automatically. A stopped assessment remains available for inspection.
A successful fresh guest run removes the project and images unless you used
`-keep`. The chat, measurements and private record remain.

On restart the supervisor finishes any interrupted chat append, records
the interruption and checks the inventory and earlier submissions. A
completed read replays its verified result under the original ID. A
pending write can proceed only from its original file state. If the
intended bytes are already present, the supervisor records the missing
receipt and skips the write. A partial write or unexpected change stops
the assessment. Replay uses the original call ID and preserves the
distinction between the model proposal and a planted fault.

Time spent offline counts against the case and current item deadlines.
The coverage retry shares its original deadline. A request interrupted
in flight still spends its reserved turn. Restarting cannot grant more
turns, writes, corrections or reviews. A completed guest run with its project
retained needs no model requests to restore a missing `04_case/REPORT_DONE`.
The supervisor rechecks the reviewed files and restores the original release date only
if approval still holds.

## Interpret the measurements

Phase records include elapsed nanoseconds, injected faults, turns and
tool calls. Each call records elapsed time, bytes and failure status.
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
