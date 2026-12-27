# Who used a Windows session?

Stay within the requested hosts and interval. For Remote Desktop,
read `/skills/dfir-investigation/references/rdp-events.md` before
interpreting the events.

## Trace one session

- [ ] Identify which host recorded the event. Mark the available
  interval, reboot boundaries and gaps. Keep the time basis and the
  record order within each log if the clock changes.
- [ ] Find the account, peer, logon type and result. In Security,
  compare 4624 successes with 4625 failures. Group failures by account,
  source, type, status and substatus. Inspect the exceptions, including
  single failures. Today's accounts cannot establish earlier existence.
  Logon types include network (3), service (5), unlock (7) and
  remote interactive (10). A network
  logon alone cannot establish desktop use or access to a resource.
- [ ] Match the logon ID on the same host within a boot. Check for
  logoff (4634). Missing logoff records leave the end uncertain.
  Keep session IDs and logon IDs separate. Look for
  changes in who had control of an existing session.

Return the supported sequence with times, direction, outcome and
export lines. Identify the missing link if the session cannot be
resolved. A recorded account alone cannot identify the operator.
Stop at the requested transition. For a wider question, repeat only
for the other sessions in scope.
