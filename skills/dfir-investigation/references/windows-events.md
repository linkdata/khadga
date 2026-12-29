# Establish the clock and log coverage

Identify the file and interval first. With `target-query -j -f evtx`,
default discovery matches the full path. A bare filename can yield zero
rows. Try `--log-file-glob='*System.evtx'`. **Group by source file and
channel before counting.** Separate similarly named logs. Filter by
provider as well as event ID. Check totals against distinct record IDs
within each log, including resets, gaps and possible duplicates.

- [ ] Within one log generation, sort by **numeric EventRecordID**.
  Show the IDs and times bracketing any reversal. For Kernel-General 1
  show `OldTime` and `NewTime`. Check Security 4616 independently.
  Verify the order of boots and identity changes before dating them.
  IDs from different channels cannot be compared directly.
- [ ] Mark boots, shutdowns and gaps. Compare Kernel-General 12/13,
  Kernel-Power 41 and EventLog 6005/6006/6008. Separate boot time from
  reports about the previous shutdown. Check dropped audits (Security
  1101) separately from clearing (1102). Explain the effect on negatives.

## Reading individual records

**Copy field values INSIDE the loop.** Dissect can reuse an earlier
record's timestamp and user ID objects for a later event. Saving whole
events with `list(Evtx(f))` or `dict(event)` can silently change them.
If you did this, reread the file before relying on those results.

If `target-query -j -f evtx` omits a needed field, sample the extracted
log with Dissect's EVTX reader. Save only the fields needed for your check.

```python
from dissect.eventlog.evtx import Evtx

fields = ("EventRecordID", "EventID", "TimeCreated_SystemTime", "Security_UserID")
rows = []
with open("saved.evtx", "rb") as f:
    for event in Evtx(f):
        if not rows:
            print(list(event.keys()))
        rows.append({k: str(event[k]) for k in fields if k in event})
        if len(rows) == 3:
            break
for row in rows:
    print(row)
if not rows:
    print("No records decoded")
```

For the actual check, replace the sample limit with the relevant filter.
Check diagnostics, file selection and reader coverage before interpreting
an empty result. Fields vary by provider and event ID. Preserve host,
channel, provider, event ID, record ID and time. Select the fields
that answer the question.
Splitting display text on spaces loses timestamps and paths.

**Keep long messages in `/work`.** Inspect their lengths first. For
script blocks, group fragments by block ID and check their order and
completeness. Show only relevant excerpts with record locations.
