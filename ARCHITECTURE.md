# Architecture

The application has one analysis core and two presentation layers. No model, external provider, extension loader or runtime package download is involved.

1. **Acquisition** — `store.py` validates inputs and records an ordered manifest in SQLite WAL. A separate database, chain of custody and reports directory belong to each case.
2. **Execution** — `core.py` supervises up to two workers concurrently. Each top-level file is a job. Fresh jobs run twice in separate processes. Completed jobs replay once against the stored extraction on resume. Writes to the index, checkpoint and audit entry share a transaction. Interrupted running jobs can be repeated.
3. **Extraction** — `worker.py` prepares imports and installs the restrictions from `sandbox.py`. `scan.py` identifies formats before dispatch and maintains recursive byte and item budgets. `engines.py` emits typed records via the scan context. Failures and skipped branches feed the coverage list. Transform paths distinguish logical member offsets from original file offsets.
4. **Verification** — both file digests are checked before and after parsing. Replay compares the complete ordered result including locations, values, methods and gaps. A mismatch suppresses the job's observations. The explicit verification command also checks stored artifact rows and FTS content. It records a new audit event.
5. **Interpretation** — normalized timestamp fields drive a UTC timeline. Exact entity equality yields a list of artifact IDs per identifier. The bundled rule AUTH-001 v1 emits a suspected [T1110.001](https://attack.mitre.org/techniques/T1110/001/) mapping when three distinct password failure times for the same account and IP occur within five minutes. Stale configuration and typing mistakes are alternative explanations. No online lookup occurs.
6. **Review** — `query.py` maps supported questions and structured filters to artifact selections. `reports.py` renders a common snapshot. `web.py` serves a loopback FastAPI application and static React bundle. Results are paged at the API boundary. The whole snapshot still resides in server memory.

## Data mapping

The model uses compact Python field names. Conceptually, timestamp corresponds to ECS @timestamp, original_time to the source time, file to the case evidence reference, kind to event.action, domain to event.category and location to a record pointer. The export is not an ECS serialization. An observation's rank is a review priority from 0 (technical metadata) through 3 (CTF candidate). Rank 2 highlights selected anomalies and transfers. Priority is independent of certainty.

## Adding a parser

Register identification in scan.py, then route to a bounded function in engines.py. Bind each observation to an exact record and report unsupported branches. Import required libraries before the sandbox is applied. Test a valid sample and malformed inputs through the isolated worker. The API builds domain and type groups from actual observations, so a new domain appears in the viewer automatically.
