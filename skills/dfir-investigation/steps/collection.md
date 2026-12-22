# Review and revise

Each `review` starts a fresh critic. Ask one focused question. Include
the relevant scope and export lines. For a coverage or draft review,
attach a UTF-8 snapshot. Give the filename relative to `/work`.
The critic can look up saved exports only.
Khadga keeps the exchange under `/project/case/reviews/` as
`N.request.md` and `N.reply.md`.

For a consequential dispute, give the records and competing
explanations. For example,

```json
{"question":"Does turn-012:3 establish connection direction? Compare the time and peer with turn-015:6–8."}
```

## Coverage before synthesis

**Skip this step for a single finding or a draft correction.**
For a full investigation, reopen the target review named in
`/work/progress.md`. If none is named, check
`/project/case/reviews/1.request.md` and `/project/case/reviews/1.reply.md`
for the survey. Compare the original targets and branch notes with
`/work/progress.md`. Restore missing answers, unresolved leads and
citations. Include the sources and intervals checked, failed reads,
exclusions and corrections. Reopen any row where a feasible check
could change the conclusion.

When ready, call `review` with

```json
{"question":"Review coverage against the scope and original target list. What material gaps remain after checking the saved records?","file":"progress.md"}
```

Save the review number, scope, key export lines and decision in
`/work/progress.md`. Before repeating a review, identify what changed
within its scope.

## Decide what to pursue

Test objections against the records. For a proposed link, check which
identifier the records share and when it was valid. Distinct names alone
cannot establish distinct hosts. Fix errors in your notes and draft
or refute the objection with evidence. For an unresolved material gap,
narrow the claim or reopen the relevant branch. Write one open box,
mark it active in `/work/progress.md` and follow the checklist in
`/skills/dfir-investigation/steps/coordinate.md`. Return to this review
when the check is resolved or blocked.
Leave optional leads for the examiner. Agreement is unnecessary.

## When to finish

Keep working while an open question has a feasible check that could
change the answer or its confidence. For a stalled task, name the new
source, method or test that could resolve it. If there is none, record
the limit and move on. Revisit a critique when the evidence changes.
When the remaining questions are answered or blocked, read
`/skills/dfir-investigation/steps/report.md`. **Check ONE finding per
review** before drafting the full report.
