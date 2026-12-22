# What happened to this file?

For NTFS history, try `target-query -j -f usnjrnl` with the image or
`usnjls` with the partition offset. Save large output in `/work`. Check the
available interval and inspect a sample before filtering.

For metadata only, select the needed attributes. Avoid dumping raw
records or extracting strings. They can contain file data.

- [ ] Find the name and parent directory. On the same volume, follow
  the full file reference (MFT entry and sequence number). The same
  path can hold different files over time. Count distinct file
  references separately from names and journal events.
- [ ] Search again by that reference, including other names. Pair old
  and new names in journal order and check both parent references.
  Leave a missing side unresolved.
- [ ] Distinguish creation, data changes, deletion and the last known
  state. Reason flags accumulate until close. Repeated flags need
  not mean repeated writes. A summary alone cannot order changes.

For a known MFT entry at capture, put the image before the range.
Replace both Ns with the segment number.

```sh
target-query -j -f mft.records --compact /project/evidence/image.raw --start N --end N
```

Check the volume first. Several NTFS volumes can return the same
segment number. A different sequence on the same volume breaks
the identity match. Scan the full table only for a remaining question
such as finding other paths under a parent. Limit negative findings
to the records and interval examined.

For a question about use or copying, compare in-scope browser records,
shortcuts, Jump Lists or destination records. A path reference alone
cannot establish file contents or completed delivery.
For a known shortcut or directory, limit the search with
`target-query -j -f lnk IMAGE --path PATH`.

Return the shortest supported sequence with times, volume, file
reference, decisive journal records, export lines and gaps.
