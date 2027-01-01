# Memory capture

Choose the check needed for the question. Reuse an established
symbol match, process list or clock anchor from the same capture.

1. Establish format, target OS, architecture and acquisition time.
   Use the format's offset table or range lengths to locate segments.
   A signature inside a range can be stored data. Distinguish unmapped
   addresses from a truncated file.
   Verify supplied symbol files against the observed kernel.
   Treat profiles as untrusted data. Do not load plugins from evidence.
2. Verify that Volatility can resolve the target kernel and symbols.
   For Windows, try `vol -q -f /project/evidence/S1 windows.info`.
   If symbol resolution fails, compare the kernel PDB name, GUID and age
   in verbose diagnostics with `vol -q isfinfo.IsfInfo`. Record any missing
   match for the examiner. For Linux, check the exact banner and build.
   Place a verified ISF under `/work/symbols/linux/`. Create a writable
   cache directory. Use `vol --offline -s /work/symbols --cache-path /work/cache`
   with the image and a plugin listed by `vol -h`. Pass the parent
   directory to `-s`. For symbol preparation, consult
   `$ISF_TOOLS/scripts/GUIDE.md` if installed.
   Check a known process and start time before trusting the results.
   A symbol mismatch leaves coverage unresolved.
3. Compare process lists with other available views. Follow parentage,
   command lines, user sessions, modules, open handles and timestamps.
   Account for terminated processes and possible identifier reuse.
   Compare snapshots by start time and parentage as well as process ID.
4. Relate sockets to owning processes and local and remote endpoints.
   Distinguish listeners from established connections and transferred data.
   Seek independent records for execution, persistence or file activity.
5. Record the command, symbol identity, capture limits and any inconsistent
   views. Try a feasible alternative before declaring a block. An empty
   result from a failed parser cannot establish absence.
