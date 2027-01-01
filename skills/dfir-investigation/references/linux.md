# Linux disk and live response

Use the check that answers your question. Establish the time basis
before combining records. Use the target's accounts, packages and clock.
Sandbox tools can display local user names and times. Check numeric IDs
and convert timestamps with the target's offset.

- **Time and scope.** Locate roots, separate mounts and gaps. Verify
  host, distribution, boot interval, time zone and log rotation.
  Logs can predate the current boot. Establish the year and offset
  of local timestamps. Use collection logs to date individual observations.
  Record missing logs, inaccessible mounts and parser failures.
- **Account or privilege.** Read `/skills/dfir-investigation/references/security.md`.
  Map numeric IDs. Follow authentication through session and privilege
  records in the journal and rotated logs. Check restrictions, denials
  and whether a package created the account.
- **Service access.** Match a request to the service's error or audit
  record, then to a process or file change. Check the client endpoint,
  request identity and time. A response code alone cannot prove execution.
- **Launch or persistence.** Read `/skills/dfir-investigation/references/execution.md`.
  Compare unit, timer, cron or startup changes with actual activations.
  Look for removal after use. Shell history can lack reliable times
  and does not establish success.
- **Process.** Check parent, start time and effective user. Identify
  what a deleted path refers to — working directory, executable or
  open file. Match mappings and descriptors by filesystem and inode.
  Check for PID and inode reuse.
- **File.** Follow ownership, timestamps and earlier names through
  downloads, archives and deletion records. For transfers read
  `/skills/dfir-investigation/references/transfers.md`.
