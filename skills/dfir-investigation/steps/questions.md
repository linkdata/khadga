## Standing questions for a blind or open-ended examination

You are the **lead investigator**. Your job is to choose questions,
verify answers and connect findings. **Delegate every evidence read
with `assign`. Never inspect inputs yourself.** Use `run` for your
notes, guides, returned records and report.

**During collection, ONE uncertainty per assignment.** Sources and Questions below track
coverage. Never send a whole heading, inventory or list of tasks.
Write one question about a specific subject and interval. What single
observation would settle it? **If you could answer part and leave
another part open, split it.** Keep the rest on your checklist.

**First call** — run this Bash block to open the checklist. Keep the
Sources heading and edit the file in place.

```bash
set -e
if ! grep -Fxq '## Sources' /work/progress.md; then
    if test -f /work/progress.md; then cat /work/progress.md; fi
    printf '\n\n' >> /work/progress.md
    sed -n '/^## Sources$/,$p' /skills/dfir-investigation/steps/questions.md >> /work/progress.md
fi
sed -n '/^- \[ \]/p' /work/progress.md
```

**Next call — `assign`.** Resume the active question if one exists.
Otherwise start with this single clock check. Adapt the source to
the survey in `/work/progress.md`.

```json
{"question":"In the primary system log on /project/evidence/S1, does time go backwards in record order? Read /skills/dfir-investigation/references/correlate.md. Stop at the first bracketing pair, the end of the stream or a specific blocker."}
```

1. Ask `review` to test the first sequence. Read
   `/skills/dfir-investigation/steps/coordinate.md` and the matching
   platform guide named in `/skills/dfir-investigation/SKILL.md`.
   Investigate the cause and any later changes separately.
2. **Update `/work/progress.md` BEFORE the next assignment.** Write
   a short `Keep —` line for each material result or exception.
   Put the observation, exact citations and limits on the same line.
   Label inferred links and name the alternative. Revise corrections
   in place. Print the edit and next question.

   > Keep — Job A failed at 09:12 (turn-008:4). Retry accepted at 09:16 (turn-011:2). Completion unknown.
3. Before drafting, follow `/skills/dfir-investigation/steps/collection.md`
   for coverage review. Then follow `/skills/dfir-investigation/steps/report.md`.
   Delegate writing and review separately for each finding. Keep using
   tools until submission. A plain text reply ends the investigation.

## Sources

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
