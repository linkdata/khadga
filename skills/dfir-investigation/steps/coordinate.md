# Assign one open check

Read `/work/progress.md`. Choose the gap most likely to change an
answer. Check existing exports first. If they settle it, record the
answer yourself. Otherwise save **one active question** in the notes.
If the source is unclear, use `/skills/dfir-investigation/references/survey.md`
to choose one.

1. **Can one observation settle this?** A request to inventory a
   source or to identify, date and explain an event is too broad.
   If the subject is unknown, find one candidate first. Leave
   attribution, consequences and other candidates for later checks.
2. **Call `assign` with one short question and a stop condition.**
   Name the subject, interval, source path and exact guide. The
   investigator sees only your question and the shared files.
   Skip command recipes, numbered lists and requests for tables.

   ```json
   {"question":"In /work/requests.jsonl, did job A start at the sign-in in turn-008:17? Read /skills/dfir-investigation/references/execution.md. Stop at the matching outcome or a gap in that session."}
   ```

3. **Record the answer before delegating again.** Check the decisive
   lines using `/skills/dfir-investigation/references/records.md`.
   Save material results, exceptions and blockers as cited `Keep —`
   lines in `/work/progress.md`, including checks you settled yourself.
   Keep pointers to omitted details and follow-up exports on those lines.
   Update the relevant box now. Print the edit and next open question.
   For safe edits read `/skills/dfir-investigation/references/checks.md`.

## STOP before changing topics

As lead, use `/skills/dfir-investigation/references/correlate.md` to
link answers. Compare attempts, failures and retries. Reopen a
contradicted conclusion. Check the next unmatched transition that
could change the answer. Apply the same split to critic suggestions.

Keep detailed tables in linked files. Put the decisive sequence,
citations and limits in `/work/progress.md` itself for the critic.
**One example cannot close a broad box.** Compare the checked scope
with the survey. Keep `[ ]` and name the next question while another
subject, interval or exception could change the answer. Mark `[x]`
when covered, blocked with a reason or outside scope. Inspect Sources
and Questions. When only coverage review remains, read
`/skills/dfir-investigation/steps/collection.md`.
