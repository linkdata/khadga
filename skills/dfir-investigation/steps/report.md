# Finish the examiner's draft

For a focused request without `assign`, give the supported answer,
record locations, scope and uncertainty. One review can cover that
short draft. The steps below are for the lead in a full investigation.

## Plan the findings

**Read the coverage decision in `/work/progress.md` first.** If it
is missing, follow `/skills/dfir-investigation/steps/collection.md`
now. A review of the target list or an individual finding cannot tell
you what the investigation missed.

**Plan by event sequence BEFORE assigning writers.** Read the
`Keep —` lines, answers and corrections in `/work/progress.md`.
Append the writing checklist there.

- **One sequence, one file, one writer.** Follow one subject through
  related events, including failures, retries and the last known
  outcome. Separate independent activity even if it overlaps in time.
  Give each material observation and exception one place in the plan.
- List the filename, subject, boundaries, note and record locations
  and questions served. For example,

  `- [ ] F3.md · job A during session B · notes 18–21 · jobs.md · turns 008–011 · Q2, Q5`

- Check the plan against every `Keep —` line and question. A question
  can draw on several findings. Record uncovered parts as gaps. **Do
  not use the standing questions as writing assignments.** If an answer
  depends on a disputed link between sequences, assign a short finding
  on the link after reviewing both source findings.

## One writer and one independent critic per finding

**Finish this cycle for ONE finding before starting the next.**
The lead coordinates and assembles the report. Use a fresh writer
and a fresh critic each time.

1. **Call `assign` for one checklist entry.** Give a neutral question,
   boundaries and locations. Leave out your answer, event summary and
   suspected cause. For example,

   ```json
   {"question":"Write one finding in /work/F3.md. What happened to job A during session B? Read /skills/dfir-investigation/steps/finding.md, the writing decisions and lines 18–21 of /work/progress.md, /work/jobs.md and turn-008 through turn-011. Leave other jobs to the lead."}
   ```

2. **Call `review` with the finding alone.** Give the same neutral
   question, note lines and export locations. Ask the critic to check both
   directions. What does the finding claim beyond the records?
   What material steps or exceptions in the records did it leave out?
3. Check objections and suggested citations against saved records.
   Refute a mistaken objection with evidence. Otherwise **edit the
   finding now**. Narrow any claim you cannot settle.
4. **Read back the saved edits before the next `assign`.** Search all
   findings so far by subject and disputed wording. For example, run
   `grep -inC 2 -e 'job A' -e 'delay' /work/F*.md`. Read the matching
   paragraphs, headings and conclusions. Does any passage still imply
   that job A caused the delay? Fix unsupported versions and check again.
5. **Check off this entry in `/work/progress.md` immediately.**
   Append the review number and decision to each affected entry.
   Quote the old and new words for material changes. For example,

   `F3 · review 4 · “Job A caused the delay.” → “The delay followed job A. Its cause is unknown.” · turn-009:7–9`

   For a refutation give the reason and record lines. If the finding
   stood unchanged, say so. **Do not batch decisions at assembly.**

Reopen affected entries if the boundaries or evidence change. For
new collection within scope, follow
`/skills/dfir-investigation/steps/collection.md`.

After an interruption, check the files and saved reviews. Resume the
first unfinished step. Review an existing draft before assigning more
writing. Before assembly, check that every finding has a review decision.

## Assemble the reviewed findings

Now read `/skills/findings-report/SKILL.md` and
`/skills/findings-report/report-template.md`. **Build section 2 first.**
Use `cat` to join the reviewed files in report order. Edit a copy in
`/work` and keep the originals for comparison. **Do not regenerate
the findings from notes or shorten them to meet a word count.**

1. **Before editing, call `review` on the joined originals.**
   Let the critic see every passage, including previously approved text.

   ```json
   {"file":"joined.md","question":"Challenge the inferences in every finding. Test each conclusion and stronger claims in the body against the records. Compare repeated accounts and cite the passages to reconcile."}
   ```

   If necessary, split at finding boundaries and compare shared claims
   across parts yourself. Verify objections. Refute with records or
   narrow the claim in the working copy. Read back the edits and
   log corrections in `/work/progress.md` as above.
2. **Check the joined copy against the writing checklist.** Move any
   misplaced steps, exceptions, citations and limits to the planned
   finding. Resolve conflicts against records or state the uncertainty.
   Replace duplicate accounts with a reference like “See F3 for timing.”
   Keep the qualification needed for each local conclusion.
3. **Run `diff -u` on the joined originals and edited copy.**
   Inspect every change. Exit status 1 means the files differ.
   Where did each removed fact go? Restore lost steps. Undo stronger
   wording unless the records support it. Repeat the search in step 4
   above on the edited copy for each logged correction.

## Write and review the report

Insert that section unchanged into the UTF-8 draft in `/work`.
Distinguish investigative questions from the examiner's brief.
Redact secrets. Leave missing administrative details explicit.

1. **Put only observations in the timeline.** Link events to findings.
   Show failures, retries, session boundaries, clock changes and gaps.
   Keep inferred causes, actors and outcomes in the findings.
2. Answer each question in one or two sentences with its essential
   limit and finding IDs. Leave event histories in the findings.
   If the answer needs a new inference, test it in a finding first.
3. **Write the short answer last.** Select the most important
   conclusion sentences and copy them **word for word** into 1.1.
   Add finding IDs separately. Include the principal limitation.
   If a sentence cannot stand alone, fix it in the finding first.

**Save the latest decisions in `/work/progress.md` before calling
`review`.** Khadga freezes them for the critic. Attach the draft for
a **whole-report review**. Point the critic to the decision lines.
Ask which earlier claims survive anywhere in the draft, even in
different words. Ask it to check the short answer against the exact
conclusions, the timeline against observations and the notes for
missing exceptions. The critic cannot open your other files.
If the draft cannot fit, send sections separately and a concise
synthesis for the overall check. Explain any review gaps.

## Submit the draft

As lead, test objections and suggested citations against the records.
**Repeat the search in step 4 on the file you will submit.** Include
answers, asides, references and timeline entries. Does each verb
still match the evidence? A caveat elsewhere cannot qualify a claim
of fact. Save any new decisions in `/work/progress.md`.
Describe reviews performed, remaining gaps and disagreements in section 4.
For a material correction, **attach the revised report**. Name the
changed claim in the question. Ask the critic to find every restatement,
verify the claim and its citations, and flag any remaining conflicts.
If the report cannot fit, send relevant excerpts and list the sections
left unchecked. Identify any claims the revision replaces.
Compare the final section 2 with the reviewed originals again.
Check the saved draft for omissions and exposed secrets. Leave
release to the examiner.

Call `submit_report` with the finished file, for example
`{"file":"draft.md"}`. Khadga saves a snapshot in `case/triage.md` and
ends the investigation. If the file is rejected, fix it and retry.
