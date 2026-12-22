# Expand one topic at a time after the first pass

Read `/work/progress.md`. First observations are leads. Follow-up
boxes track unanswered questions. **Work on ONE branch at a time.**
On resume, reopen the active branch. Check its return condition
and print the open box. Reuse guides already read in this session.

## Open a topic before collecting more evidence

Choose the open question most likely to change a conclusion.
**Read the topic guide** linked from the platform guide in
`/skills/dfir-investigation/SKILL.md`. If none fits, use the platform
guide itself. Use `/skills/dfir-investigation/references/checks.md`
for the branch format. If the source is unknown, consult
`/skills/dfir-investigation/references/survey.md` for that source only.

Link the branch file in `/work/progress.md`. Write the question, guide
filename, return condition and one open box for one fact from one
source in the branch. Print the saved check.

## Follow the checklist

Read `/skills/dfir-investigation/references/examine.md` and
`/skills/dfir-investigation/references/records.md`.

1. Test only the open check. Save the observation or concrete blocker
   and its export lines immediately in the branch file. Print the saved
   lines. Tick the existing box in place when the check is finished.
   A tick means checked. State the outcome, including any uncertainty.
2. **First check of the first topic — CALL `review` NOW**, before
   opening another box. Send only the claim, scope and export lines.
   Omit `file`. Skip if already reviewed or there is no observation.

   ```json
   {"question":"Task T names A (turn-008:17). Does the start event at turn-011:4–6 show that T launched A? Check the link and give the limits."}
   ```

   Check objections against the records. Save the review number and
   your decision in the branch. Correct errors or explain a disagreement.
   If an objection needs more evidence, write the smallest check as
   the next open box and return to step 1.
3. If another check could change the answer and the return condition
   is still open, write one box and repeat from step 1.
4. Otherwise verify the citations using `records.md`. For a subtopic,
   answer the parent's open box and resume that branch.

## STOP before changing topics

**Write the answer below the table in `/work/progress.md`**, even
if the row stays open. The coverage critic sees this file and can
check exports. It cannot follow a link to your notes.

> Persistence — Task T names A (turn-008:17). At sign-in T started A
> (turn-011:4–6). Completion is unknown. Next — Did A leave output?

Include the decisive sequence, limits and remaining leads. Cite
their export lines. If blocked, name the gap. If no leads remain,
say so. Print the saved answer. Mark Follow-up `[x]` when every part
of the row is answered, blocked or outside scope. Otherwise keep
`[ ]` with the next question. Update the active path when you
choose the next row.

## When a lead appears

Before pursuing a lead, even from a critic, search `/work/progress.md`,
topic notes and saved results. Reuse an answer if it covers the same
subject and interval with adequate sources and methods.

Save leads for other questions in the parent as you see them.
For a necessary subtopic, link another file and mark where to resume.
Mark optional leads separately. When new evidence challenges an answer,
reset its Follow-up to `[ ]` with the question to revisit. Preserve
the first observation. Correct earlier claims and give the reason.

## After the last topic

Print the table with `grep '^|' /work/progress.md`. **If any Follow-up
is still open, work that row next.** Once all rows are accounted for,
read `/skills/dfir-investigation/steps/collection.md` for coverage review.
