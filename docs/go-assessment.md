# Synthetic assessment

`khadga assess` measures a small, repeatable exercise. It accepts a generated
Linux guest capture, creates a FAT12 image and runs six model sessions in
separate Linux sandboxes. Do not supply real case data. The default model is
a local stub. The opt-in Linux tests also use only generated inputs and stubs.

## Prepare the input

Follow the [examiner’s guide](../README.md) for a quick offline test.
The two small files in that example exercise the checks without a VM.

For measurements use the actual `serial.log` and `mem.raw` from the
`linux-isf-tools/tests/e2e` QEMU guest. Capture RAM after the guest's boot
checks print `ISFTEST-READY`. Keep both regular files in a private directory
outside the checkout. The importer checks the serial log and scans for
the three strings above. These checks identify fixture content. They cannot
establish provenance or prove a process ran.

The supervisor copies the capture into fresh scratch space and creates a
160 KiB disk with `BOOT.LOG` and `AUDIT.LOG`. A read-only worker verifies
the image, hashes all three files and extracts the known observations.
Prompts contain fixed fixture data and the relevant model submissions.
Neither raw RAM nor arbitrary serial output is sent to the model.

## Use a private model

Get operator approval before using a shared model server. Set the private
[local settings](settings.md) to the HTTPS host, port and
model ID. Pipe a bearer token from a trusted credential helper into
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

## Checks and measurements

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
A new session starts with a fresh prompt. Call IDs connect writes to tool
results. Reasoning appears in sequence when the server returns text.
Token counts alone cannot recover it. The log excludes credentials,
request headers and encrypted fields. An interrupted or malformed turn
may have no completed output to record.

To follow the same stream from another terminal, run
`tail -n +1 -f DIR/chat.jsonl` using the printed directory. Keep this log
and both `metrics.json` and `run.json` private. The supervisor updates the
measurements throughout the run. The checkpoint can contain the current
model response needed to replay a tool exchange.

## Resume an assessment

Use the directory printed on stderr, one level above `project/`.

```sh
khadga assess -resume DIR
```

For a gateway run, repeat `-gateway` and the original protocol choice
(`-chat` if used). Supply a fresh credential on stdin. The model settings
and limits must match. Omit `-guest` and `-keep`. Resume uses the existing
private directory and keeps the project. Only one supervisor can use it
at a time.

A fresh run becomes restartable after the initial read-only inventory
and first checkpoint. Failed and interrupted projects are then kept
automatically. A stopped assessment remains available for inspection.
A successful fresh run removes the project and images unless you used
`-keep`. The chat, measurements and private record remain.

On restart the supervisor finishes any interrupted chat append, records
the interruption and checks the inventory and earlier submissions. A
pending write can proceed only from its original file state. If the
intended bytes are already present, the supervisor records the missing
receipt and skips the write. A partial write or unexpected change stops
the assessment. Replay uses the original call ID and preserves the
distinction between the model proposal and a planted fault.

Time spent offline counts against the case and current item deadlines.
The coverage retry shares its original deadline. A request interrupted
in flight still spends its reserved turn. Restarting cannot grant more
turns, writes, corrections or reviews. A completed run with its project
retained needs no model requests to restore a missing `04_case/REPORT_DONE`. The supervisor
rechecks the reviewed files and restores the original release date only
if approval still holds.

## Interpret the measurements

Phase records include elapsed nanoseconds, injected faults, turns and
write attempts. Each write records elapsed time, bytes and failure status.
Each turn records the serialized request size, stream and largest event
sizes, time to first meaningful output, longest pause, disconnects, usage
and visible `<think>` tags. First output includes connection setup, queueing
and any unstreamed reasoning. Unavailable usage counters are zero. Reported
tokens describe actual requests. They do not reveal loaded context capacity.
The independent input guard is 80% of 64 KiB of serialized JSON.

A completed gateway run supplies `suggested_limits` for this fixture.
It multiplies peak time to first output and slowest item time by four,
rounding up to 30 seconds and one minute respectively. Coverage includes
both attempts. The turn budget matches the longest session. Compare peaks under different
loads before applying these suggestions. An idle run can underestimate
queueing time. Use them only for this fixture. The command never changes
settings. This small sample does not calibrate long scans, large tool output
or production context windows.
