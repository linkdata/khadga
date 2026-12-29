# Examine sources

Choose a question and identify what could confirm or contradict the
proposed answer. Prefer a targeted read that distinguishes the possibilities.

**Use the existing reader.**

1. Reuse a verified extract or run an installed command. The tool list
   is partial. Check `command -v` and the relevant plugin or option.
   For Windows readers see `/skills/dfir-investigation/references/windows-tools.md`.
2. If the command lacks a field, check the installed library's API.
   Use Python to call the reader, filter records or correlate results.
3. **Custom decoding is a last resort.** Name the gap first. Test one
   sample with `"timeout":30` on the `run` call before scaling up.
   Preserve raw values and format versions. Verify decisive fields
   against a specification, known example or independent reader.
   Mark unverified results as leads.

There is no procfs, so use pipes or regular files in place of Bash
process substitution like `<(…)`.
Use `&&` between dependent commands so a later success cannot hide a failure.
If the output size is uncertain, save it in `/work` without secrets.
Check the exit status, diagnostics and `wc -lc FILE`. In a separate
call select rows and fields. Even one line can be large.
Piping into `head` can stop the producer early.

Follow the platform guide's link for the current question.

For file activity, follow creation, access, renames and deletion.
Check allocation in filesystem metadata. Failure to find the owning
file leaves the block's allocation state unknown.

Inspect field names before filtering a batch. Show the field that
matched and its record identifier. Count distinct events, files or rows
as appropriate. Keep different timestamp fields separate and reconcile
subtotals with the source.

Inspect diagnostics and try a feasible alternative if a tool fails.
Record the scope and limits using `/skills/dfir-investigation/references/records.md`.
A second view of a record is still one source. For related observations,
read `/skills/dfir-investigation/references/correlate.md`.
