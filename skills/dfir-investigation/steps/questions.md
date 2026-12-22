## Standing questions for a blind or open-ended examination

First use `run` to read `/work/progress.md`. Keep the survey.
If the table is missing, append it once with

```bash
printf '\n\n' >> /work/progress.md &&
grep '^|' /skills/dfir-investigation/steps/questions.md >> /work/progress.md
```

Resume any pending row with a check already written. Otherwise
start with the row closest to the survey's next check.

**ONE row at a time.** Repeat for each pending observation.
Leave all Follow-up boxes open during this first pass.

1. Write before collecting. In a pending row, fill in “Source
   and check” with one source and one fact to test. After each edit,
   verify the saved row with `grep -F` on its question.
2. Choose the platform guide in `/skills/dfir-investigation/SKILL.md`.
   Follow its link for this topic. Reuse guides already read.
   **Use ONLY the step for the fact you wrote down.** Leave the
   rest of the topic checklist for follow-up.
3. Show the record identifier and the field you set out to check.
   Stop at the first answer or a concrete blocker. If you need a
   different source, record what blocked the original check first.
4. Replace Pending with **ONE observable fact** about that check.
   Cite every export line needed to verify it, including a heading
   if it supplies the path or field name. Drop unsupported details.
   If blocked, record the reason and cite the attempt. Put the next
   question after `[ ]` in Follow-up. Leave interpretation for that check.

For example, enter “Task definition — which program does T name?”
If `turn-008.out` names task T on line 16 and its action on line 17,
fill the last three cells with “T names A”, “turn-008:16–17” and
“[ ] Did A run at sign-in?”

| Question | Source and check | First observation or blocker | Export lines | Follow-up |
|---|---|---|---|---|
| Was the system compromised or misused? How did access begin and what ran? | | Pending | | [ ] |
| Which accounts were used? Were credentials exposed or privileges raised? | | Pending | | [ ] |
| Was persistence attempted or established? Could access remain? | | Pending | | [ ] |
| Is there evidence of discovery or command and control? Which peers were involved? | | Pending | | [ ] |
| Was lateral movement attempted into or out of this host? What succeeded? | | Pending | | [ ] |
| What data was accessed or staged? Was exfiltration attempted or completed? | | Pending | | [ ] |
| Were traces hidden or defenses impaired? What was altered, destroyed or disrupted? | | Pending | | [ ] |
| Which systems were affected? What are the first and last supported events? | | Pending | | [ ] |

**When every row has an observation or blocker**, read
`/skills/dfir-investigation/steps/coordinate.md` to investigate the
open questions in depth. Review coverage before synthesis.
A text reply ends the investigation.
