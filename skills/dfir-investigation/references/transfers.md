# Did the data reach its destination?

Trace one object between two endpoints. Mark which side produced each
record. Distinguish each attempt and its result.

- [ ] What existed at the source? Follow access, staging, archives and
  deletion. Compare members, sizes or hashes when available. A matching
  filename alone cannot identify the contents.
- [ ] What path was available? For removable storage, relate device and
  volume identifiers to the mount and time of use. For network activity,
  establish direction, account, peer and resource. Separate connection,
  authentication and access to the object.
- [ ] What arrived? Compare the requested operation, failures, retries
  and destination records. A successful local copy can coexist with
  an unsuccessful transfer. State where the evidence ends.

For packet captures, keep verified copies in `/work` with the correct
`.pcap` or `.pcapng` extension. For an offline view try
`TZ=UTC tcpdump -nn -tttt -r capture.pcap`.

Return the sequence with times, endpoints, outcome and export lines.
