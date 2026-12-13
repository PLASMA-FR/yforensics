# Handling untrusted evidence

Use a dedicated, patched Linux analysis workstation or VM with a trusted installation, private case storage and read-only evidence mounts. Keep originals stable for the lifetime of a case. Working copies should preserve acquisition hashes. Reading may update access time on an ordinary writable filesystem.

## Controls

- Ingestion walks regular files, rejects symbolic links and multiple hard links, and computes SHA-256 and SHA-512 incrementally. Parsers read a descriptor opened with O_NOFOLLOW on each component. Case creation refuses destinations within the source directory.
- Each parse uses a separate Python process, isolated imports, a temporary working directory and a minimal environment. Libraries load before untrusted bytes are read. A Linux seccomp allowlist denies opening new files, launching programs and network operations after startup. Resource ceilings include 12 CPU seconds, 20 wall seconds for the subprocess, 768 MiB address space and zero regular-file output. A failed worker yields an incomplete job. The supervising process computes hashes separately.
- Archives are read in memory. Absolute paths, traversal, links, excessive expansion and encrypted ZIP members are skipped. Nested content is bounded to 16 MiB per child, 64 MiB cumulative per source, a 100× expansion check, 256 children and depth 1, 4 or 6. The ratio check uses the member's compressed size for ZIP and container length for other formats. Profiles cap initial parsing at 1, 16 or 64 MiB. Disk layout readers can seek beyond that prefix. The source count is limited to 1,000. Each worker retains at most 2,999 observations and 199 gap messages.
- SQLite evidence is deserialized into memory with trusted schema disabled and query-only mode. Parsers never execute macros, binaries, scripts or evidence-supplied commands. No network lookup, decryption attempts, credential recovery or dynamic malware analysis is provided.
- The viewer binds only to IPv4 loopback and validates Host, Origin and fetch metadata. It serves compiled local assets with a restrictive CSP. Reports escape HTML and render evidence as inert text.

## Residual risks

Case directories, the Python environment, the current working directory and same-host users must be trusted. Keep generated files private. Reports can contain personal data, source paths, names and identifiers. Metadata filtering is not a redaction guarantee. The local viewer has no authentication and should never be forwarded or exposed on a shared network. Browser history can retain search text. Do not open untrusted case databases.

The worker filter is defense in depth. Native library flaws, parser bugs, malicious filesystem races, resource exhaustion across many jobs, malformed Unicode and changes to a live source remain risks. The supervisor, hashing, report generation and viewer have no case-wide resource quota. The audit log is hash chained and unsigned. An attacker with write access could rewrite the database and recompute it. Archive the head and reports independently. Reproducibility cannot establish authenticity, intent or attribution.
