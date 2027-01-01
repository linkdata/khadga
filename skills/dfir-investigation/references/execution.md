# Did the program run?

Choose one launch or one way a program could start. Follow it from
configuration or request to the last observed effect.

- [ ] What requested it? Check the parent, invoking account, arguments,
  path and time. For a service, task or startup entry, identify its
  creator, enabled state, trigger, execution account, required session,
  privilege level and target separately. Separate arguments passed to
  the target from settings that govern when it runs.
- [ ] Did it start? Compare process, scheduler or service history with
  independent launch traces such as Windows Prefetch. Check failures
  and later retries. For each stage, separate the instructions you
  decoded from the actions you observed. A later artifact can support
  several possible launch paths.
- [ ] What did it do? Test the expected effect against output files,
  system changes or process results. A removal command and later
  absence alone cannot establish what removed a file or when.
  For remote activity, link the initiating session to the receiver.

If reputation matters, compute SHA-256 from the recovered file before
using `virustotal`. Record the file, digest, lookup source and retrieval
time. Treat detections as leads. Establish execution from local traces.

Use process identifiers within their lifetimes on the same host.
Distinguish the caller, execution identity and any human attribution.
For persistence, check separately whether the trigger and target
remained usable at capture.

Return the supported sequence, decisive export lines and unresolved
steps. A successful launch can still end in failure.
