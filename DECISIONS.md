# Design decisions

- Keep case data outside the repository and use a separate SQLite database per case. Read originals through regular file descriptors. No evidence execution, network enrichment or credential recovery.
- Limit the index to supported observations and metadata. Arbitrary text, raw packet bodies, browser secrets and memory contents do not belong in a searchable report. Treat even metadata and filenames as sensitive.
- Use a Linux subprocess boundary and hard resource ceilings for untrusted parsers. Stop closed if the sandbox is unavailable. Report limits and unsupported inputs explicitly.
