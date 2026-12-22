# Write one check at a time

One box asks for one observable fact from **one source** about one
subject and interval. If you could answer half the question, split it
before you run anything. If the subject is unknown, identify it first.

**ONE question per branch file.** Keep completed boxes and one open
box. Queue other leads as plain text in the parent.

Before reading evidence, ask **what result would end this branch?**
Choose one question about origin, identity or effect. Allow yes, no
or unknown with a specific gap. Avoid assuming a change. For example,
ask what happened to a file before asking who deleted it.

For example, in `/work/scheduled-tasks.md`,

```md
## Did the sign-in task run?

Parent — `/work/progress.md`. Return when scheduler history shows
whether task T started program A at X's Tuesday sign-in, or when
the relevant history is unavailable or inconclusive.

- [x] Which program does task T name in its definition at capture?
  Task T, Action = A (turn-008:17).
- [ ] Does scheduler history show task T starting program A at X's
  Tuesday sign-in?

Working answer — T names A. Execution remains unknown.
```

To return the answer, follow “STOP before changing topics” in
`/skills/dfir-investigation/steps/coordinate.md`.

## Save each result

Append with a quoted heredoc. For an edit, read the current file.
Match just the task line. In Python use `assert text.count(old) == 1`
before `text.replace(old, new)`.

**If the match fails, preserve the rest of the file.** Reread it
and copy the current line exactly. Never rebuild the remaining lines
from memory. If the retry misses, append a correction identifying
what it supersedes.

Print the saved change in the same call. For an edit, check what
was removed with Python's `difflib.unified_diff`. For an append, use
`tail`. Keep the write separate from evidence commands.
