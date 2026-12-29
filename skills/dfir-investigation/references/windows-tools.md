# Reading Windows disk records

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
the artifact you need. Save the list before filtering. The first page may
show only loaders. Try related names and check the function directly
with `target-query -f prefetch --help` before declaring a reader absent.
**Use `-j` for JSON records.** Redirected output can be a binary
RecordStream. Keep diagnostics separate, for example
`target-query -j -f evtx /project/evidence/image.raw > events.jsonl 2> events.err`.
Check the exit status and warnings, then inspect field names.
Piping into `head` can interrupt the reader with exit status 141.
Select objects whose `_type` is `record`. Display only needed fields
from a small sample. Exclude secrets before writing or printing records.

For Prefetch, use one record per entry. The default repeats runs for
each linked file.

```sh
target-query -j -f prefetch --compact /project/evidence/image.raw > runs.jsonl 2> runs.err
```

Check the status and diagnostics. Inspect `filename`, `prefetch`, `ts`,
`previousruns` and `runcount` on selected records. Keep `linkedfiles`
in the file until needed.

For network usage, Dissect calls the SRUM reader `sru.network_data`.
Inspect the application's time buckets and sent and received bytes.
An aggregate cannot identify the peer, content or outcome of one operation.

```sh
target-query -j -f sru.network_data /project/evidence/image.raw > traffic.jsonl 2> traffic.err
```

For Registry keys and values, start with `target-reg`. For cells in an
extracted hive, use `dissect.regf.RegistryHive(f).walk()` on a binary
file handle. It yields `(offset, allocated, cell)`. `True` means allocated.
**An unallocated cell alone cannot prove a deletion.**
Check value types and preserve raw bytes before interpreting binary data.

Check for companion journals when examining databases.
For raw matches, establish the offset, allocation and owning object
before attributing content to a file.
