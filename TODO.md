# Coverage in 0.1

Each area below is partial. The table distinguishes implemented analysis from remaining work. Generated fixtures exercise representative paths. An untested variant may return only a parser gap.

| Area | Implemented | Remaining or outside scope |
| --- | --- | --- |
| Ingestion | Directories, dual hashes, magic signatures and MIME, mismatch and unusual name checks, entropy and duplicate links | Incremental cross-case cache, hardware adaptation and distributed case storage |
| Archives | Bounded ZIP, TAR, GZip, BZip2 and XZ recursion, libarchive readers for 7z and RAR | 7z and RAR variants unvalidated, no unlocking |
| Documents and mail | PDF page count, text patterns and attachments, zipped Office XML, macro container names, EML headers and attachments | Full revision, macro, hidden-layer, MSG and MBOX analysis |
| Images and media | Pillow dimensions and selected EXIF, JPEG and PNG trailers, CTF RGB LSB pass on small PNGs, WAV format, Mutagen duration | Palette and alternate bit planes, spectrograms, complete video analysis |
| Databases and browser | SQLite tables, Firefox and Chromium history hosts and timestamps | WAL, deleted rows, cache and download joins |
| Logs | ISO timestamps, selected authentication and transfer phrases, IP and email patterns | EVTX, registry, journal, shell history and broader OS artifacts |
| Disk | Partition reader, FAT, NTFS and EXT root listings via Dissect, embedded ZIP signature check in selected formats | FAT fixture tested, other filesystem variants unvalidated, no full directory reconstruction, deleted files, E01 or AFF |
| Memory | Minidump directory, thread, module and range counts | No Volatility integration or full process reconstruction |
| Network | Ethernet PCAP and PCAPNG, IP and ARP endpoints, TCP and UDP ports, DNS questions with packet numbers | No conversation reassembly, full protocol decoding or object extraction |
| Executables | Static PE and ELF architecture and sections | No YARA, Sigma, capa, unpacking or malware verdict |
| Decoding and CTF | Base64 lines, explicit base32, hex and URL transforms, nested paths, common flag formats, single line-break join | No external validator, general playbook language or multi-source flag assembly |
| Reconstruction | UTC timeline, shared identifier groups, one tested authentication lead and ATT&CK mapping | No full graph visualization, process tree, comprehensive rules or ATT&CK database |
| Review | Local CLI and one-case viewer, paged results, question templates, citations and report downloads | No web ingestion, live job streaming, raw hex viewer, notes, per-section CSV, arbitrary question answering or million-row performance guarantee |
| Validation | Regression, hostile archive tests and a synthetic development benchmark | Independent blind corpus and production qualification pending |

Credential harvesting, session data extraction, automatic password or key trials, offensive capabilities and sample execution are excluded. Encrypted inputs remain coverage gaps. No external AI or plugin runtime ships.
