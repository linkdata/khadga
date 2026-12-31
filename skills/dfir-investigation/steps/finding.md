# Write ONE finding

Read the writing checklist, earlier review decisions and assigned
lines of `/work/progress.md`. Read the investigator's detailed notes.
**Write only your sequence.** Check related corrections against records.
Use the handoff to locate records and decide the answer yourself.
Leave the overall questions and other sequences to the lead.

If asked to test a link between findings, read the named files.
Cite both findings and the decisive export lines on each side.
Show what connects the events and what could break the link.
The critic can read the exports but cannot open the other findings.
Skip their event histories.

1. Follow `/skills/dfir-investigation/references/records.md` to check
   the original export status and decisive lines. **Trace the subject
   through the records in order before drafting.** Look between the
   first and last events. Preserve each material change, failure and
   exception even if the handoff skipped it. **Before claiming a field
   or event is absent, reopen the source and follow-up exports.** If
   only a summary is available, say what it omits and leave the
   underlying record unverified. Narrow unsupported claims.
2. Write the finding to the file the lead named. Use the format in
   section 2 of `/skills/findings-report/report-template.md`.
   **Observation** gives the source, subject, time basis, decisive
   values and exact successful export lines for each event. Use
   one-based positions in the export. A line labelled 42 on the
   third line of `turn-008.out` is cited as `turn-008:3`.
   **Interpretation** explains what connects those events. Name the
   strongest alternative and the evidence that would distinguish it.
   **Could every observation be true and your conclusion false?**
   Check what each recorded field actually measures. Timing alone
   cannot identify an actor or a cause. Bound an empty search by
   the records and interval checked. Leave unexamined contents unknown.
3. End with **Conclusion** — one short sentence the lead can copy
   unchanged into the summary. Name the subject, what the evidence
   establishes and the limit that matters most. It must stand alone.
   Compare the sequence with your draft for omissions. Read each
   heading and the conclusion alone. Would either become false under
   a plausible alternative? Qualify it there.

Return the filename, note lines covered and any unresolved point.
Flag a misplaced event or a needed change of scope for the lead.
Leave other writers' files untouched.
