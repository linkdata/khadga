# Finish the examiner's draft

For a focused request, give the supported answer, record locations,
scope and uncertainty. One review can cover both the evidence and the
short draft when the same text serves both purposes.

## Check the findings BEFORE drafting a full report

**Read the coverage decision in `/work/progress.md` first.** If it
is missing, follow `/skills/dfir-investigation/steps/collection.md`
now. A review of the target list or an individual finding cannot tell
you what the investigation missed.

Choose one material claim in `/work/progress.md`. Reopen the decisive
lines. Verify command success, subject, time and outcome. Test the
strongest contrary evidence. If a critic already checked the same
claim on the same evidence, reuse that review.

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
file in `/work`. Lead with the short answer. Distinguish investigative
questions from the examiner's brief. Include incident sections when
relevant. Compare each answer in `/work/progress.md` with the findings.
Build the timeline from the checked sequences in your notes. Show
failures, retries, session boundaries and last known state. Mark
clock changes and gaps. Redact secrets. Leave missing administrative
details explicit.

Attach the saved draft once for a **whole-report review**.
Ask about missing answers, unsupported links, contradictions and limits
lost in the summary.
If the draft cannot fit, send sections separately and a concise
synthesis for the overall check. Explain any review gaps.

## Submit the draft

Test objections and suggested citations against the records.
**Apply corrections everywhere**, including the summary and timeline.
Read the summary against the timeline in order. For each “before”,
“after” or causal claim, point to both events and the link. Narrow
the wording if only overlap or a possible explanation is supported.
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
