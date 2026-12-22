# Record the evidence

Choose the fields that answer the question before printing examples.
For each reusable extraction, note its path, format, usable record count
and any missing sources or parser warnings. Check that note before repeating
a long query. Keep original times and their bases with each finding.

## Check the citation before saving an answer

**Show the status and the exact lines together.** Use the original
tool result if still in view. To reopen a non-sensitive line such as
`turn-008:17`, run

```bash
cd /project/case &&
awk '$1 == "turn-008.out" {print $1, $2}' exports.tsv &&
awk 'NR == 17 {print NR, $0; exit}' exports/turn-008.out
```

Look for `turn-008.out success` and the requested line number.
Read the fields. Do they show the same subject, time and result?
Cite the original export and object, record or offset. For sensitive
lines select only the fields you need.

## Check the source

For a working file, check the producing command's status and omissions.
Display decisive fields with `run` so the critic can reopen them. Treat
failed output as a lead. Confirm the observation with a successful
evidence read before citing it. Reprinting a partial file or export
cannot confirm it. If blocked, record the failure and its limits.

Record tool versions and options where they affect interpretation. If a
line contains a secret, redact it in notes and cite its location. Printing a
note only shows what the note said.

**If two reads of the same record disagree**, check every field used
in the claim against the source. Try an independent reader or a different
method. Correct the script in `/work` and rerun it if needed. Name the
superseded export and its replacement. Flag any unresolved discrepancy.

Record the criterion, time interval and sources for a negative search.
A filter or truncated output can hide matches. Explain failed approaches,
what remains unknown and the effect on conclusions. Update the conclusion
when the evidence changes. Preserve the contrary observation and why the
earlier interpretation failed.
