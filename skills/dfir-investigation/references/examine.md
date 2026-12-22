# Examine sources

Choose a question and identify what could confirm or contradict the
proposed answer. Prefer a targeted read that distinguishes the possibilities.

Use `command -v` to find utilities. There is no procfs, so use pipes or
regular files in place of Bash process substitution like `<(…)`.
Use `&&` between dependent commands so a later success cannot hide a failure.
If the output size is uncertain, save it in `/work` without secrets.
Check the exit status, diagnostics and `wc -lc FILE`. In a separate
call select rows and fields. Even one line can be large.
Piping into `head` can stop the producer early.

Follow the platform guide's link for the current question.

For file activity, follow creation, access, renames and deletion.
Check allocation in filesystem metadata. Failure to find the owning
file leaves the block's allocation state unknown.

Prefer a tested reader. If you write a decoder, keep raw values and any
format version alongside the labels. Check each label that affects a
finding against a specification, known example or independent reader.

Inspect field names before filtering a batch. Show the field that
matched and its record identifier. Count distinct events, files or rows
as appropriate. Keep different timestamp fields separate and reconcile
subtotals with the source.

Inspect diagnostics and try a feasible alternative if a tool fails.
Record the scope and limits using `/skills/dfir-investigation/references/records.md`.
A second view of a record is still one source. For related observations,
read `/skills/dfir-investigation/references/correlate.md`.
