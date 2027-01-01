# Projects and assessments

The [examiner’s guide](../README.md) covers setup and the first investigation.
Starting or resuming an investigation allows the
[configured models](settings.md) to receive case data. Use a separate
private folder for each investigation and protect its entire contents.
For an offline test, use
[`khadga practice`](#offline-practice) or `khadga synthetic`.

## Project folders

Put verified evidence copies for one machine in `evidence/`. Run `khadga`
in its parent folder. [Reopen or resume](#reopen-or-resume) in the same
folder. Only one supervisor can use the project at a time. No run ID or
resume flag is needed.

| Path | Purpose |
|---|---|
| `evidence/` | Original files. A read-only worker inventories the tree in filename order, including nested files. |
| Top-level `*.md` and `*.txt` | Use `-brief FILE` to select one for investigation. Practice reads all eligible files. |
| `case/inventory.json` | Source IDs, names relative to `evidence/`, byte counts and SHA-256 digests. |
| `case/progress.md` | Triage results and links to the checklist and critiques, or per-image checks during practice. |
| `case/exports/` | Generated image records or captured triage output. |
| `case/reviews/` | Saved questions, optional file snapshots and replies from triage critics. |
| `case/findings.md` and `case/review.md` | Findings and review for practice text checks. |
| `case/triage.md` | Automated draft from the submitted file or a direct answer. |
| `.khadga/` | Private checkpoint, ordered chat and metrics. Keep this directory intact. |
| `.khadga/work/` | Persistent working directory for blind triage commands, mounted at `/work`. |

Use regular evidence files with UTF-8 filenames. Links and special files are
rejected. Files stay in place. The inventory includes at most 10,000 files
and must fit in 8 MiB of JSON. Preserve evidence provenance separately.

### Blind disk and memory triage

Use one project per machine. Include one or more nonempty files, such as
disk images, memory captures from different times and a symbol archive.
Verify each working copy against its source. Leave unrelated files and
examiner notes outside `evidence/`.

The worker sees `/project/evidence/S1`, `/project/evidence/S2` and so on.
Use `case/inventory.json` to look up original paths. Numbers follow the
directory walk in filename order. Verify capture times independently.
For a blind test, use neutral names on the working copies. A tool that relies
on a filename extension or a companion filename may need an explicit
format or a working link under `/work`.

The model chooses what to read and can write Bash and Python scripts.
The configured Chat Completions server
must be permitted to receive data from **any evidence file**.

Check the [private settings](settings.md) and run from the project root.

```sh
khadga check-settings
khadga
```

Khadga checks system tools and any kit configured in
[`sandbox.kit`](settings.md#forensic-tool-kit). To override the kit, run
`khadga -kit /absolute/path/to/trusted/tools`. Keep the kit outside the
project. See [host setup](host-setup.md) for installation and sandbox checks.

Blind triage starts with a [target survey](../skills/dfir-investigation/steps/targets.md).
The model gets the neutral source paths, available tools, command limits
and a short checklist. It maps each input, asks a critic to check the
list and leaves one next check in `/work/progress.md`. A text reply
hands the files to a fresh [investigation session](../skills/dfir-investigation/SKILL.md).
The lead chooses one small checklist question at a time. Look for
`call assign` in the monitor. Each call starts a [separate investigator](../skills/dfir-investigation/steps/item.md)
with the same model, tools on disk and working files. The lead waits
for an answer, checks the cited lines and updates the checklist before
choosing another item. The skill guides these decisions. Khadga does
not grade the answers or decide when to tick a box.

The model can read procedure and source guides as needed. Bash can
also use utilities on the sandbox's `PATH`. By default, project guidance,
other case files and previous conversations stay out of the initial prompt. The
tools work offline. For memory analysis, put any available Volatility
symbols in the kit's `symbols/` directory.

After the survey, the lead and assigned investigators can use
[`virustotal`](settings.md#virustotal-lookups) for SHA-256 reputation.
The supervisor checks its private cache. A configured key enables online
hash queries unless you pass `-no-virustotal` on this invocation. Inspect
the source and retrieval time in the chat. A cache miss or no detections
leaves reputation unresolved.

**For a question-directed examination**, add `-brief questions.md`.
This starts the investigator directly, without the survey or separate
assignments, so the brief can limit collection.
Name the question, allowed sources and any time range. For example,
“Using event logs alone, did the last remote connection resume an
existing session? Give the record locations and any uncertainty.”
The skill asks for a direct answer to a focused question. Check the
commands in `.khadga/chat.jsonl` to see which sources the model used.
The brief guides the investigator and leaves all evidence files readable.
Use one nonempty UTF-8 file of up to 8 KiB in the project root. Give its
visible filename ending in `.md` or `.txt`, without a directory or link.
Khadga includes its name, digest and contents in the investigator's prompt
and private chat, including after compaction. The critic sees only what
the investigator submits and the saved records it opens. The file itself
is never mounted. Keep the same brief and option on resume. To follow up
on a blind result, start a separate project with verified evidence copies.

**Follow the investigation in `case/progress.md`.** The investigator
keeps a [source checklist and question table](../skills/dfir-investigation/steps/questions.md)
in `.khadga/work/progress.md`. The analyst's opening command adds the
checklist once, preserving survey notes and edits on resume.
Look for [record order and event links](../skills/dfir-investigation/references/correlate.md)
before relying on the timeline. Repeated attempts can have different
outcomes, and several sessions can overlap the same change.
Look for the intervals examined, supporting lines and unresolved leads.
An initial answer may leave other sources unchecked.
The [working checklists](../skills/dfir-investigation/references/checks.md)
can branch into linked files. For instance, a persistence question
could lead to separate checks on task registration and execution.
Look for the next task, evidence for completed checks, blocked reads
and follow-ups. The investigator can add, reopen and reorder checks.
Look for earlier work on the same lead before repeating a search.
A completed check can leave a question unanswered.
Compare the original target list in the first inventory review with the
updated notes sent for coverage review.

The investigator can edit `.khadga/work/progress.md` and keep detailed
notes, scripts and drafts alongside it. Filenames are up to the
investigator. Saving a file has no effect on which task runs next.

Use the work numbers to find commands in the private chat. A reference
such as `turn-001:3` means line 3 in `case/exports/turn-001.out`.
Check the underlying records and the scope of any negative searches.

Each command gets a fresh Linux sandbox with read-only access to the
evidence files, committed exports in `/project/case/exports/` and saved critiques
in `/project/case/reviews/`. The sandbox provides a
`/project/case/exports.tsv` index with filenames, command status and byte counts.
There is no model connection or procfs.

The analyst passes a shell script directly to `run`, for example
`{"command":"wc -l progress.md"}`. Khadga starts Linux Bash with
`pipefail` in `/work`. Files there persist across calls, sessions
and reboots. For example, the analyst can run
`mmls /project/evidence/S1 > list` and later `grep -i sector list`.
The worker's home and `/tmp` reset for each command.

Protect `.khadga/work/` as sensitive case data. Tools can leave symbolic
links there. Never follow them on the host. Keep the checklist and files
submitted for review as regular files. Hard links, special files,
inaccessible directories or changes to the private directory's permissions
can block the next mount.
Treat working files as untrusted. Never execute recovered programs or
scripts. Verify leads against the evidence and cite original records.

Monitor free space on the project volume and under `/var/tmp`. There are
no CPU, memory or disk quotas. An abrupt shutdown can leave private
temporary files under `/var/tmp`.

Khadga saves combined output in `case/exports/`. Each triage command
defaults to 15 minutes and has a 128 MiB output limit. The investigator
can set `timeout` in whole seconds for one command, up to four hours.
If the command times out, the investigator sees the failure and can
continue. Tool discovery has 15 minutes.
Live triage has no overall deadline. Keep an eye on model usage and
progress through the checklist.

The monitor marks a rejected call `not executed`. It created no export.
An exit status means a command ran. Check the command and diagnostic
output before interpreting that status. For example, `grep` returns 1
when no lines match. Status 141 can mean a reader such as `head`
closed a pipe early. The model and monitor both get a SIGPIPE hint.
For a bounded read, save the output in `/work`, check that the command
succeeded, then select rows. Confirm observations from partial output
with a successful read.

The model sees a [page of output](development.md#triage-commands-and-exports)
sized to leave room for follow-up work. For large results it can repeat
the same command with `start` to continue at a
line number or `match` to filter by regular expression. These options
can reuse the latest successful export after verification. An ordinary
repeat runs again and may see changes to `/work`. The model can also
read any previous export directly, including partial output from failed commands.

A header such as `complete lines=1-3,5` describes what was shown.
It makes no judgement about the value of those lines. References help
locate records. Khadga accepts the analyst's answer with or without them.
Check the command, status and truncation notices in `.khadga/chat.jsonl`.
To find an export's SHA-256 digest, match its ID in `.khadga/run.json`
under `receipts[].export.id` and read the adjacent `sha256` field.
A successful command can simply print a working note. Trace each
observation back to evidence.

Watch the terminal or follow `.khadga/chat.jsonl`. Investigation sessions
have no turn cap. At the [context threshold](settings.md#triage-context-windows)
Khadga asks for a short working note with tools disabled. The note
should start with the active question, working file and next step,
including the stopping condition when known. The analyst continues
in a fresh context with the checklist, note and recent result when they
fit. An assigned investigator keeps its own question through compaction.
The lead's checklist stays available in `/work/progress.md`.
A large result may
become an export path and line number. Check summaries against the
original chat and exports.

An invalid function name or argument in a complete call returns a tool
error so the investigator can try again.

### Critiques and the draft

During the same investigation the model can call `review` to ask a
[fresh critic](settings.md#optional-reviewer) a question. It can include
a snapshot of one UTF-8 text file from `/work`. The critic can search
saved command output with `read_record`, including uncited records,
failed commands and lines the investigator never displayed. A critic
can select a passage with `start` and `end` (inclusive line numbers)
before filtering with `match`. For example,
`{"file":"attachment","start":12,"end":18}` rereads lines 12–18 of
the submitted file as it was when the review began. The critic cannot
open other working files by name. Khadga checks the entire export's digest
even for a one-line lookup. The critic has no shell, write access or
direct access to evidence files.

When a summary groups rows or leaves out material fields, look for a
pointer to the detailed records on the corresponding `Keep —` line.
Writers and critics should check those records and any follow-up exports
before reporting an absence. A summary alone establishes only what it shows.

Inspect `case/reviews/1.request.md` and `case/reviews/1.reply.md` together,
then repeat for each numbered review. The
investigator receives the reply and its path, or just the path for a
large reply. For a full investigation the skill suggests three checks
during collection.

1. **During the survey**, a [target critic](../skills/dfir-investigation/steps/target-critic.md)
   checks the listings for missed targets and unsupported inferences.
   The investigator then uses the [standing questions](../skills/dfir-investigation/steps/questions.md)
   to choose checks and revise the plan as evidence emerges.
2. **After the first chronology check**, the investigator asks a fresh
   [critic](../skills/dfir-investigation/steps/critic.md) to test the
   proposed order against the records. Later reviews use this same guide,
   each with a fresh context.
3. **Before synthesis**, a [coverage review](../skills/dfir-investigation/steps/collection.md)
   compares the checks performed with the scope, original inventory
   and saved records. Look for a review of the working checklist
   and a decision on each material gap before drafting.

For a focused request a single review can suffice. The investigator
can correct an omission, refute an objection with evidence or explain
what remains unknown. The skill calls for continued work while there
is a feasible check that could materially change the answer. The
[report guidance](../skills/dfir-investigation/steps/report.md) asks
the lead to plan one finding per event sequence in `/work/progress.md`
before drafting. Each entry names its file, subject, boundaries, sources
and the questions it helps answer. One writer covers the sequence even
when several questions rely on it. A separate critic checks the claims
and looks just beyond the boundaries for missed events. Before the next
assignment the lead checks objections against records, edits the affected
findings and reopens them to check every version of the claim. Look for each
decision in the next checklist snapshot, including the old and revised
words or the evidence for rejecting an objection. A disputed link
between sequences gets its own short finding and review.

Before editing, the lead sends the joined findings to a fresh critic.
The critic checks conclusions and stronger claims in the body against
the records, including unchanged text, and flags repeated accounts.
Each sequence gets one detailed account. The lead replaces duplicates
with references and compares the edits with the originals for missing steps
and stronger wording. Each question still gets a direct answer with
its limits and finding IDs. The lead copies selected conclusions verbatim
into the short answer and limits the timeline to observations. A
whole-report critic starts with the decisions in the frozen snapshot of
`/work/progress.md` and searches the draft by subject and old wording.
Look for the critic's `read_record` call for `progress.md` in the
private chat. These notes help spot omissions. Check the underlying
records for support. For a material correction, the lead attaches
the revised report and asks the critic to check the changed claim
wherever it appears. If only excerpts fit, the lead lists the sections
left unchecked.

**To request an interim report**, open another terminal in the same
project and run `touch .khadga/report-now`. Leave this file empty.
Khadga passes a fixed request to the analyst on its next turn and
repeats it while the file remains. A command or review already underway
can finish. The request survives compaction and restart. You can see
delivery in the monitor and `.khadga/chat.jsonl`.

The analyst can use saved records and working files to finish the report.
The request asks the analyst to stop collecting and identify unfinished
checks. It cannot guarantee the model will comply. Submission ends the
investigation. To pause and continue later, interrupt with Ctrl+C instead.

**At `TRIAGE_DRAFT`, open `case/triage.md`.** The investigator can edit
a report in sections, request critiques and call `submit_report` with
just the filename. Khadga saves the submitted version even if the working
file changes later. A direct text answer from the investigator also
ends triage. The initial survey cannot submit a report unless the
examiner asks for an interim draft.
Khadga saves it even if the investigator skipped review or supplied no
citations. Check claims against the evidence, including source coverage,
time zones, alternative explanations and unresolved objections. Only
the examiner can authorize release.

To practice the reporting process on generated records, use the separate
[full report exercise](#full-report-exercise). It cannot process this
investigation.

### Reopen or resume

**Completed investigation.** Run `khadga` in the project folder. It
verifies the saved checkpoint, draft, inventory, exports, reviews and
chat, then shows the draft location. This needs no settings, brief or
model connection. It does not recheck evidence files or current tools.
A stopped investigation stays stopped and shows the reason.

**Interrupted investigation.** Repeat the original command in the
original project. Keep the evidence, brief, skills, settings and tools
unchanged. You may rotate `model.token`. If tools change, Khadga reports
the old and new counts and lists added or missing commands. Even with
the same names, a changed kit path or file fingerprint prevents resume.
Restore the original tools and select the same kit with `sandbox.kit` or
`-kit DIR`. For a system-only run, omit both.

Khadga can restore a missing `case/progress.md` from its checkpoint.
Conflicting edits stop recovery. If a command left an export without
a saved receipt, preserve it for inspection. Repeating the command
could duplicate a write in `/work`.

**To investigate again**, preserve the original project and start in a
new folder with verified evidence copies in `evidence/`. Do the same for
changed skills or a new checkpoint format.

## Offline practice

Use `khadga practice` in a separate project for small text exports or
generated practice images. It uses a local stub, needs no configuration and
resumes with the same command. For example, try these generated records.

```sh
practice=$(mktemp -d) && cd "$practice" || exit 1
mkdir evidence
printf 'time=09:00 port=3051\ntime=09:05 port=3051\n' > evidence/service.txt
printf 'Check for repeated ports.\n' > brief.md
khadga practice
```

**Text coverage** runs when the evidence fits the
[export limits](#check-export-coverage). Practice also accepts a single
record. The model sees source IDs and all records. Look up an ID in
`case/inventory.json` and count lines from one in that file. At
`PROBE_PASSED`, compare `case/findings.md` and `case/review.md` with
the original lines. The stub scripts a passing review.

For ordinary images, mixed binary and text evidence, empty files and
oversized inputs, practice stops at `INVENTORIED`. Khadga explains why
and makes no model requests. Start a separate investigation with
`khadga` for disk or memory investigations.

### Generated image runbook

The [five-item checklist](../internal/assessment/checklist.md) exercises
project startup and recovery on the test suite’s generated FAT12 images.
Run `khadga practice` in a project containing only one to four such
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

Automatic selection applies to `khadga practice`.
[Triage](#blind-disk-and-memory-triage) reads only a file explicitly
selected with `-brief`.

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
Investigations use Chat Completions automatically. For practice with
the configured model, run `khadga practice -gateway` for Responses or
`khadga practice -gateway -chat` for Chat Completions. Scratch exercises
also accept `-gateway`, for example `khadga assess -export FILE -gateway`.

With bearer authentication, put the credential in `model.token` in your
private `~/.config/khadga/khadga.json`. Only the supervisor adds it to
requests on the final hop. With `model.auth` set to `none`, omit the token.
No command reads a credential from stdin.

Both modes support HTTPS and HTTP. HTTPS is the default and verifies the
server certificate. HTTP sends all traffic, including any token, unencrypted.
The host relay accepts hostnames only when every result is a private or
loopback address. It uses the first address, ignores proxy settings and
rejects redirects. Additional host mounts are never used.

Investigations stream `POST /v1/chat/completions`. Practice and scratch
gateways use `POST /v1/responses` with `store: false` unless you add `-chat`.
The generated report exercise requires `-chat` when using a gateway.
There is no automatic fallback. Chat requires one choice, a matching finish
reason and a stream terminator. Both protocols validate the full turn
before dispatch and replay the tool result by ID. Each file tool can
change only its assigned file. A storage preference cannot verify server
retention policy.

## Practice assessment checks

1. The model supplies three rows with the web port, audit path and client
   port, and literal memory assignment. Khadga checks these fields against
   the generated fixture and deliberately drops the audit row.
   The retry prompt omits the audit log. To recover the client port, the
   model must call `bash` with the assigned disk inspection command before
   writing the three rows. The command dumps the disk from the first
   audit sector into `project/case/exports/audit.hex`. The model sees the
   first 200 lines or 16 KiB, whichever comes first. The full export stays
   on disk with `-keep`. This tool is exclusive to the guest retry.
2. The five-line draft has two port fields, one exact excerpt per log
   and a sentence explaining the limits of memory matches. The harness
   checks the fields and excerpts, then changes the web port from 8080 to
   8081. Both the checker and a fresh review session must catch the
   conflict. The reviewer evaluates the explanation. The program checks
   that the explanation is present.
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

## Full report exercise

Run `khadga assess -report` for a scripted offline example. To test a
[private model](#use-a-private-model) with Chat Completions, run

```sh
khadga assess -report -gateway -chat
```

This command creates its own small FAT12 disk, NUL-delimited sample and
readiness log. It
keeps the project in the private assessment directory printed at startup.
It accepts no case evidence or guest directory. Blind triage stays separate.

Read `project/report/assessment.md` and compare it with the original
records under `project/evidence/`. The logs describe file access and a
client session. Can you identify the peer or establish a transfer?
The exercise withholds the network capture. Look for gap `G1` in the
answer to Q3, limitations, coverage and gap table.

| Under `project/` | What to check |
|---|---|
| `case-brief.md`, `case/observations.txt`, `case/scope.txt` | Questions, exact citations and the blocked check |
| `report/draft-N.md`, `case/review-N.md` | Each version and its independent session verdict |
| `case/review-N.sha256`, `report/cited-files.sha256` | Verified inputs and outputs for each review and the final report |
| `case/REPORT_DONE` | Automated exercise outcome and date, separate from examiner authorization |

The binary embeds the [report skill](../skills/findings-report/SKILL.md)
and [template](../skills/findings-report/report-template.md). The writer
and reviewer use separate sessions. Only the exercise reviewer receives
the `PASS` or `REVISE` instructions. By default they use the same model.
You can [select another reviewer](settings.md#optional-reviewer) on the
same gateway. Each receives the checked records. One correction is
allowed. The final reviewer sees both versions to check the amendment.
Neither reviewer receives prior chat or the earlier verdict.
The offline example scripts a passing review.

In the private chat, a `format_check` entry comes from Khadga. It
identifies a missing field, broken reference or mismatched excerpt.
A finding that combines earlier observations may cite their IDs or
the gap record without copying the excerpts again. A `REVISE` verdict
comes from the reviewer. For example, G1 explains why a transfer
remains undetermined. It cannot establish that no transfer occurred.

The expected outcome is `COMPLETE_WITH_LIMITATIONS` with an inconclusive
verdict. A missing mandatory result, failed final review or changed
citation leaves the exercise `INCOMPLETE`. Keep every version. A model
pass alone cannot issue the marker. Verify the conclusions yourself.

After interruption, repeat the command with `-resume DIR` using the
private assessment directory, its original settings and the same
gateway flags. A completed restart rechecks the files without another
model request.

## Monitor and retain the chat

`khadga` and `khadga practice` print the state directory, live chat and
final outcome to stdout. Read JSON metrics from
`.khadga/metrics.json`. A completed project shows its outcome again without
replaying old turns. Errors and gateway warnings go to stderr.

On startup and resume, Khadga first checks known tools in the sandbox
without mounting evidence. It prints the number available out of the
number tested and lists available and missing commands. The model receives
the available list. Bash can also run other installed commands.

Khadga then computes each file’s SHA-256 digest in a read-only sandbox
before the first model request. During a long read, stdout shows
the MiB hashed, total MiB and percentage for the current file about every
five seconds as data arrives. Khadga rechecks all inputs and tools before
saving a draft. Startup messages stay out of the model conversation and
`chat.jsonl`.

`khadga assess` prints JSON metrics on stdout and the private assessment
directory and live chat on stderr. Both streams can contain case data.
Keep redirected output in a private location outside the project. During practice,
a top-level `.txt` or `.md` file can become examiner guidance.

Watch each prompt as it is submitted, then follow returned reasoning,
assistant text, calls, injected changes and tool results as turns complete.
Partial stream fragments cannot authorize writes. The monitor escapes
terminal controls. Each header shows UTC time, event number, the active
role, session, turn and event type.

During an investigation the monitor and `case/progress.md` use `survey`
for the initial inventory, `lead` for coordination and synthesis,
`worker` for a delegated check and `critic` for an independent review.
With `-brief`, the investigator is labeled `analyst`.

Compare the input estimate with the current model's window.
Previous usage comes from the preceding response in that session when
the provider reports token counts.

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

For a scratch assessment using a gateway, repeat `-gateway` and the
original protocol choice (`-chat` if used). You can rotate `model.token`.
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
and any unstreamed reasoning. A reported `cached_input_tokens` count is part
of `input_tokens`. Subtract it to find the uncached input for that request.
If the field is absent, cache usage is unknown. All input tokens occupy
context. Other unavailable usage counters are zero. Reported usage does
not reveal the model's context capacity or the price of a request.
In blind triage, compare the input estimates in the chat's `request` entries
with server usage in `.khadga/metrics.json`. The synthetic exercise has a
separate input limit of 80% of 64 KiB of serialized JSON.

A completed guest run through a gateway supplies `suggested_limits`.
It multiplies peak time to first output and slowest item time by four,
rounding up to 30 seconds and one minute respectively. Coverage includes
both attempts. The turn budget matches the longest session. Compare peaks
under different loads before applying these suggestions. An idle run can underestimate
queueing time. Use them only for this fixture. The command never changes
settings. This small sample does not calibrate long scans, large tool output
or production context windows.
