# Case records

A case owns an examiner, UTC creation time, mode, timezone assumption and ordered evidence manifest. Each regular file has an immutable ingest reference (absolute source path, byte count, SHA-256 and SHA-512). A job moves from queued to running, then done or failed. An interrupted running job is eligible for replay.

A finding is also an indexed artifact. Its citation identifies the evidence ordinal, nested container path, logical record or byte offset, method, tool version and transformations. Its stable ID binds these fields and the observation to the source hash. Derived events retain the source time alongside UTC. Relations cite both endpoints. An audit entry hashes its canonical payload together with its predecessor. The log detects changes relative to a trusted head. Keep a separate trusted copy of that head.
