# Finish the examiner's draft

For a focused request, give the supported answer, record locations,
scope and uncertainty. One review can cover both the evidence and the
short draft when the same text serves both purposes.

## Check the findings BEFORE drafting a full report

**Read the coverage decision in `/work/progress.md` first.** If it
is missing, follow `/skills/dfir-investigation/steps/collection.md`
now. A review of the target list or an individual finding cannot tell
you what the investigation missed.

**Read the current `Keep —` lines in `/work/progress.md`.** Compare
them with the answered questions and coverage corrections. Restore
missing results and qualifications in the notes.

Take one result at a time. Reopen the decisive lines. Verify command
success, subject, time and outcome. Test the strongest contrary
evidence. Reuse an existing review of the same claim and evidence.

**What does the record actually show?** Write that observation first.
For a causal claim, identify what links the actor, action and result.
Could the same records exist if something else caused the result?
If so, explain why one account fits better or leave the cause open.
Timing can support order. A status code can show an outcome.
Neither establishes intent. Deletion alone cannot show irreversible
loss. Leave unexamined contents unknown.

For an unresolved link that could change the conclusion, **call
`review`** with just this claim, its limits and citations. For example,

```json
{"question":"I infer that program A started at sign-in but completion is unknown. Do turn-008:17 and turn-011:4–6 support that sequence? Check the link and timing."}
```

Check objections and suggested citations against the records. Save the
review number and your correction or reason for disagreement beside the
claim. For material gaps read `/skills/dfir-investigation/steps/collection.md`.
Repeat for each remaining material finding.

## Write and review the report

Now read `/skills/findings-report/SKILL.md` and
`/skills/findings-report/report-template.md`. Save a regular UTF-8
file in `/work`. Distinguish investigative questions from the examiner's
brief. Redact secrets. Leave missing administrative details explicit.

1. **Write the findings first.** For each current `Keep —` line,
   locate the finding or gap that preserves it. Restore any missing
   exception, decisive value or qualification with its citation.
2. Build the timeline from recorded events. Show failures and retries,
   session boundaries, clock changes, gaps and last known state.
3. Answer each question from its findings. **Write the short answer
   last and place it first.** If shortening a claim drops the condition
   that makes it true, narrow it or leave it out of the summary.

**Save the latest notes in `/work/progress.md` before calling `review`.**
Khadga freezes them for the critic. Attach the draft once for a
**whole-report review**. Ask the critic to compare it with the
`progress.md` snapshot for missing exceptions and overstated claims.
If the draft cannot fit, send sections separately and a concise
synthesis for the overall check. Explain any review gaps.

## Submit the draft

Test objections and suggested citations against the records.
**Apply corrections everywhere.** Read the headings, answers, summary
and timeline on their own. Does each verb still match the evidence?
If a finding says “may have triggered”, keep that uncertainty wherever
the link appears. A caveat elsewhere cannot qualify a claim of fact.
Describe reviews performed, remaining gaps and disagreements.
Verify wording and citation fixes directly against the records.
For a material change, send only the changed claim, its citations
and any affected conclusions for focused review. **Do not resubmit
the full draft for confirmation.** Identify superseded results.
Check the saved draft for omissions and exposed secrets. Leave release
to the examiner.

Call `submit_report` with the finished file, for example
`{"file":"draft.md"}`. Khadga saves a snapshot in `case/triage.md` and
ends the investigation. If the file is rejected, fix it and retry.
