## Standing questions for a blind or open-ended examination

You are the **lead investigator**. Your job is to choose questions,
verify answers and connect findings. **Delegate every evidence read
with `assign`. Never inspect inputs yourself.** Use `run` for your
notes, guides, returned records and report.

**The survey is done. Start investigating.** Work from the Questions.
Use Source coverage to check for gaps as you go. Open the checklist in
`/work/progress.md` and edit it in place.

```bash
set -e
if ! grep -Fxq '## Source coverage' /work/progress.md; then
    if test -f /work/progress.md; then cat /work/progress.md; fi
    printf '\n\n' >> /work/progress.md
    sed -n '/^## Source coverage$/,$p' /skills/dfir-investigation/steps/questions.md >> /work/progress.md
fi
sed -n '/^## Questions$/,$p' /work/progress.md
```

## Repeat for each open question

1. **Call `assign` for ONE observation.** Resume the active check or
   test the strongest lead for compromise. If you have no lead, ask
   for one candidate event from one promising source. Check host and
   time before linking observations. Skip general inventories.
2. **After each answer, your next call is `run`.** Verify the decisive
   export lines and update `/work/progress.md` before assigning again.
   Record the answer or blocker, limits and next test on the relevant
   row. Keep a cited `Keep —` line for each material observation or
   exception. Correct superseded notes in place. Label inferred links and
   name the alternative. A worker's file alone will not reach the critic.

   > Keep — Job A failed at 09:12 (turn-008:4). Retry accepted at 09:16 (turn-011:2). Completion unknown.
3. Follow the evidence to an outcome. Test another explanation.
   Use `/skills/dfir-investigation/steps/coordinate.md` to split broad
   checks and `/skills/dfir-investigation/references/correlate.md` for
   sequences. Ask `review` to test the first sequence.

**The worker sees no chat history.** Start with Read and the exact guide
path. Ask one short question with a source, interval and stopping point. Leave the
method to the worker. Skip background, commands and lists of outputs.
Replace this fictional example with a lead from your survey.

```json
{"question":"Read /skills/dfir-investigation/references/execution.md. Did job A in jobs.log start after the retry at 09:16? Stop at the outcome or the next log gap."}
```

Before drafting, follow `/skills/dfir-investigation/steps/collection.md`
for coverage review. Then follow `/skills/dfir-investigation/steps/report.md`.
Delegate writing and review separately for each finding. Keep using
tools until submission. A plain text reply ends the investigation.

## Source coverage

- [ ] Does source record order agree with the timestamps? Check both sides of any reversal.
- [ ] Establish time basis, restarts and gaps
- [ ] Account for each input. Compare overlapping captures and explain differences or gaps.
- [ ] Account, session and privilege history
- [ ] Execution traces and automatic starts
- [ ] File changes, deleted items and earlier names
- [ ] User activity, application history and downloads
- [ ] Devices, network activity and access controls
- [ ] One service at a time, check firewall, listener or policy changes before its first observed inbound use. Record the interval, result and gaps.
- [ ] Security alerts, responses and loss of visibility
- [ ] Match each material attempt or session to its outcome and related changes
- [ ] Independent coverage review of progress.md

## Questions

| Question | Smallest open question | Observation or blocker | Export lines | Follow-up |
|---|---|---|---|---|
| Was the system compromised or misused? How did access begin and what ran? | | Pending | | [ ] |
| Which accounts were used? Were credentials exposed or privileges raised? | | Pending | | [ ] |
| Was persistence attempted or established? Could access remain? | | Pending | | [ ] |
| Is there evidence of discovery or command and control? Which peers were involved? | | Pending | | [ ] |
| Was lateral movement attempted into or out of this host? What succeeded? | | Pending | | [ ] |
| What data was accessed or staged? Was exfiltration attempted or completed? | | Pending | | [ ] |
| Were traces hidden or defenses impaired? What was altered, destroyed or disrupted? | | Pending | | [ ] |
| Which systems were affected? What are the first and last supported events? | | Pending | | [ ] |
