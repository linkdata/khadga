# Memory capture

1. Establish capture type, target OS, architecture, acquisition time and
   completeness. Identify missing regions or unsupported structures.
2. Verify that Volatility can resolve the target kernel and symbols.
   For Windows, try `vol -q -f /project/evidence/image.raw windows.info`.
   If symbol resolution fails, compare the kernel PDB name, GUID and age
   in verbose diagnostics with `vol -q isfinfo.IsfInfo`. Record any missing
   match for the examiner. For Linux, check the exact banner and build.
   If installed, consult
   $ISF_TOOLS/scripts/GUIDE.md for offline symbol preparation.
   A symbol mismatch leaves coverage unresolved.
3. Compare process lists with other available views. Follow parentage,
   command lines, user sessions, modules, open handles and timestamps.
   Account for terminated processes and possible identifier reuse.
4. Relate sockets to owning processes and local and remote endpoints.
   Distinguish listeners from established connections and transferred data.
   Seek independent records for execution, persistence or file activity.
5. Record the command, symbol identity, capture limits and any inconsistent
   views. Try a feasible alternative before declaring a block. An empty
   result from a failed parser cannot establish absence.
