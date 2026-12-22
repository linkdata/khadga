# Windows disk

Read the guide for the current question.

| Topic | Guide |
|---|---|
| Execution or persistence | `/skills/dfir-investigation/references/execution.md` |
| Accounts, privileges or defenses | `/skills/dfir-investigation/references/security.md` |
| Event logs and `dissect.eventlog.evtx.Evtx` | `/skills/dfir-investigation/references/windows-events.md` |
| Sign-ins or remote access | `/skills/dfir-investigation/references/windows-sessions.md` |
| File history | `/skills/dfir-investigation/references/windows-files.md` |
| Devices or data movement | `/skills/dfir-investigation/references/transfers.md` |
| Discovery, peer activity or timeline | `/skills/dfir-investigation/references/correlate.md` |

## Reading records

Use the examiner's sources. For NTFS alone, use partition and filesystem
metadata. Skip host reports. Check host, time settings and boot boundaries
only when relevant and in scope. For identity questions relate account
identifiers to profiles using profile mappings and audit records.

For a directory listing, `fls -o OFFSET IMAGE` lists the root. To list
children, append the numeric directory address from the parent's row.
Passing a path makes `fls` try to open another image. For example, for
`d/d 64-144-2:` use `fls -o OFFSET IMAGE 64 > fls-OFFSET-64.txt`.
Keep each listing with its volume offset, full path and address. For
example, if `/A` lists both `Logs` and `B`, open `B` to find
`/A/B/Logs`. The entry for `/A/Logs` cannot answer that question.
Before reporting a missing file, verify the parent path and cite
its complete listing. Limit the claim to what the listing covers.

For a known path, `ifind -o OFFSET -n /A/B/Logs IMAGE` looks up its
address. For a known address, `ffind -a -o OFFSET IMAGE 64` looks up
names. Check the volume and path before interpreting a miss.

Find a Dissect reader with `target-query -l '*prefetch*'` or substitute
the artifact you need. Check the function with `target-query -f prefetch --help`.
**Use `-j` for JSON records.** Redirected output can be a binary
RecordStream. Keep diagnostics separate, for example
`target-query -j -f evtx /project/evidence/image.raw > events.jsonl 2> events.err`.
Check the exit status and warnings, then inspect field names.
Piping into `head` can interrupt the reader with exit status 141.
For a sample from a saved file, use `grep -m 5 -F 'text' FILE`.
Select objects whose `_type` is `record`.

For Prefetch, use one record per entry. The default repeats runs for
each linked file.

```sh
target-query -j -f prefetch --compact /project/evidence/image.raw > runs.jsonl 2> runs.err
```

Check the status and diagnostics. Inspect `filename`, `prefetch`, `ts`,
`previousruns` and `runcount` on selected records. Keep `linkedfiles`
in the file until needed.

Compare first and last records by record ID within a log or USN within
a journal with the minimum and maximum timestamps. If the first record
says 10:00 and the next says 09:00, report the reversal. Check for clock
changes and gaps before claiming coverage.

Check registry types before decoding. Preserve raw binary values and
identify their format before interpreting them. Check for companion
journals when examining databases. For raw matches, establish the
offset, allocation and owning object before attributing content to a file.
