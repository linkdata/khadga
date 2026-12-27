# Windows disk

For a focused request use only the relevant checks. For an open
investigation work through the sources below. Record the results in
`/work/progress.md`. Use the guides as you reach each source.

- **Time and visibility first.** Check channel, record order, clock
  corrections, restarts and dropped events before sorting by time.
  Read `/skills/dfir-investigation/references/windows-events.md`.
- **Access.** Trace successes, failures and interruptions on both
  sides of each connection. Check preceding policy and firewall changes.
  Read `/skills/dfir-investigation/references/windows-sessions.md`.
- **Execution and persistence.** Compare launch history, including
  earlier runs and uncommon names, with service, task and startup
  definitions. Follow failed attempts and retries separately.
  Read `/skills/dfir-investigation/references/execution.md`.
- **File history.** Inspect the NTFS change journal and MFT. Look for
  short-lived objects and name changes across user and shared locations,
  including activity absent from current listings.
  Read `/skills/dfir-investigation/references/windows-files.md`.
- **User activity.** Compare browser downloads, recent items, shortcuts,
  folder history and application traces with the file activity. Trace
  important objects from arrival to their last observed state.
- **Devices and traffic.** Check removable storage and network use
  separately. Relate device, volume, mount and user activity. Compare
  application traffic with other evidence of transfer. Dissect's SRUM
  reader is `sru.network_data`.
  Read `/skills/dfir-investigation/references/transfers.md`.
- **Defense and accounts.** Follow detections back to their origins
  and forward through response, result and possible recurrence.
  Read `/skills/dfir-investigation/references/security.md`.

For commands and reader troubleshooting read
`/skills/dfir-investigation/references/windows-tools.md`. Use
`target-query -j` for JSON. Save large results in `/work`, check
status and size, then show selected fields. For links between sources
read `/skills/dfir-investigation/references/correlate.md`.
