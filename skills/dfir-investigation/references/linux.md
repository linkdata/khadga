# Linux disk

1. Locate roots, separate mounts and inaccessible filesystems. Identify the
   distribution, hostname, clock settings, boot intervals and log retention.
   Verify the time basis of records that lack a year or offset.
2. For account changes read `/skills/dfir-investigation/references/security.md`.
   Relate numeric users and groups to accounts. Compare authentication,
   privilege changes and session records with the journal and rotated logs.
   Track each interval, including gaps and overlaps.
3. For launches read `/skills/dfir-investigation/references/execution.md`.
   Compare service units, timers, cron and startup files with actual
   activations and process records. Check package installation times.
   Shell history can be incomplete or lack timestamps.
4. Trace file activity through ownership, metadata, application history,
   downloads, archives and deletion records. For data movement read
   `/skills/dfir-investigation/references/transfers.md`.
5. Compare audit and security events with other sources. Record missing
   logs, rotation boundaries and parser failures that affect conclusions.

Use the mounted image or verified exports. The worker's own accounts,
packages and clock do not describe the target.
