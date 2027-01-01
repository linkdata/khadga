# Put events in order

## Check the clock first

1. Choose one source with a sequence independent of wall time. Within
   one host, stream and uninterrupted run of identifiers, compare
   adjacent records in **record order**. File listing order and a
   timestamp-sorted export can both mislead.
2. Where time goes backwards or jumps, show the records on either
   side. Look for clock adjustments, offset changes, rotations,
   buffering and resets. Record old and new times when available.
   Separate the time of an event from a later report about it.
3. Save the original times, ordering evidence, gaps and export lines
   in `/work/progress.md`. Compare another source using a shared event.
   Keep uncertain intervals separate. Never apply one correction to
   the whole capture. If only a snapshot exists, say what it can date.

## Reconstruct each episode

For repeated activity, write **one row per material attempt or session**
before summarizing. Include failures, interruptions and returns.

| Start and end | Host, actor and peer | Shared field | Action and result | Export lines |
|---|---|---|---|---|
| First request to rejection | Host A, account U | Request 7 | Rejected | turn-008:4–5 |
| Retry to last observation | Host A, account U | Request 8 | Accepted, completion unknown | turn-008:9, turn-011:2 |

- Match the identifier on both sides within its lifetime. Check reuse
  across restarts. Count the same underlying event only once.
- For each important change, find **all** overlapping sessions. Work
  backwards from the change's subject or object to the session, then
  forwards from that session to the outcome. State what connects them.
  Overlap alone cannot identify the actor.
- Compare the rows. Which attempt differed? Which transition lacks a
  result? Test the strongest alternative. A later success cannot
  establish an earlier outcome. A missing object now cannot rule out
  past use. Save exceptions and uncertainty with the sequence.

When comparing captures, date each observation. A collector can list
processes and sockets minutes apart. Compare overlapping log records
before counting events. A copied log may preserve a longer interval
without independently confirming anything in the overlap.
