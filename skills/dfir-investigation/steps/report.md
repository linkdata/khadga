# Finish the examiner's draft

For a focused request without `assign`, give the supported answer,
record locations, scope and uncertainty. One review can cover that
short draft. The steps below are for the lead in a full investigation.

## Plan the findings

**Read the coverage decision in `/work/progress.md` first.** If it
is missing, follow `/skills/dfir-investigation/steps/collection.md`
now. A review of the target list or an individual finding cannot tell
you what the investigation missed.

Read the numbered `Keep —` lines and answers in `/work/progress.md`.
Append a writing checklist there. Map each material observation or
exception to one finding or an explicit gap. Keep a sequence together
when its intermediate steps change the conclusion. Split conclusions
that can stand on their own.

## One writer and one independent critic per finding

**Finish this cycle for ONE finding before starting the next.**
The lead coordinates and assembles the report. Use a fresh writer
and a fresh critic each time.

1. **Call `assign` to write the finding.** Give the question, scope,
   note lines, export or working paths and a distinct output file.
   Name `/skills/dfir-investigation/steps/finding.md` in the assignment.
2. **Call `review` with that file alone.** Name the note lines. Ask
   the critic to check each citation, missing exceptions and the
   strongest alternative. A collection review cannot replace this.
3. Check objections and suggested citations against saved records.
   Correct the file, refute with evidence or narrow the conclusion.
   Record the filename, review number and decision on the checklist.
   If a gap needs new collection, follow
   `/skills/dfir-investigation/steps/collection.md` within scope.

After an interruption, resume the first unfinished step. Before
assembly, check that every finding has its own file and review.

## Write and review the report

Now read `/skills/findings-report/SKILL.md` and
`/skills/findings-report/report-template.md`. Save a regular UTF-8
file in `/work`. Distinguish investigative questions from the examiner's
brief. Redact secrets. Leave missing administrative details explicit.

1. **State each claim in one finding.** Before joining the reviewed
   files in section 2, check where they overlap. Keep the claim with
   its evidence, exceptions and limits. In other findings, delete
   the retelling or use a neutral reference like “See F3 for timing.”
   Keep any limit the reader needs to understand the local conclusion.
   Preserve unique evidence, citations and reasoning that links events.
   Leave unrelated reviewed text alone.
2. **Put only observations in the timeline.** Link events to findings.
   Show failures, retries, session boundaries, clock changes and gaps.
   Keep inferred causes, actors and outcomes in the findings.
3. Give each question a brief, direct answer with its essential limit.
   Refer to the findings for details. Equal counts or adjacent events
   alone cannot connect two groups of records.
4. **Write the short answer last.** Select the most important
   conclusion sentences and copy them **word for word** into 1.1.
   Add finding IDs separately. Include the principal limitation.
   If a sentence needs a correction, fix it in the finding first.

**Save the latest notes in `/work/progress.md` before calling `review`.**
Khadga freezes them for the critic. Attach the draft for a
**whole-report review**. Ask the critic to check the short answer
against the exact conclusion sentences and follow the references in
the attachment. Does a heading or reference imply more than the
finding establishes? Check the timeline for inferences and the notes
for missing exceptions. The critic cannot open your other files.
If the draft cannot fit, send sections separately and a concise
synthesis for the overall check. Explain any review gaps.

## Submit the draft

As lead, test objections and suggested citations against the records.
**Apply corrections everywhere.** Check references again after edits.
Read headings, lists, asides, answers and timeline entries on their own.
Does each verb still match the evidence?
If a finding says “may have triggered”, keep that uncertainty wherever
the link appears. A caveat elsewhere cannot qualify a claim of fact.
Describe reviews performed, remaining gaps and disagreements.
Verify wording and citation fixes directly against the records.
For a material correction, **attach the revised report**. Name the
changed claim in the question. Ask the critic to find every restatement,
verify the claim and its citations, and flag any remaining conflicts.
If the report cannot fit, send relevant excerpts and list the sections
left unchecked. Identify superseded results.
Check the saved draft for omissions and exposed secrets. Leave release
to the examiner.

Call `submit_report` with the finished file, for example
`{"file":"draft.md"}`. Khadga saves a snapshot in `case/triage.md` and
ends the investigation. If the file is rejected, fix it and retry.
