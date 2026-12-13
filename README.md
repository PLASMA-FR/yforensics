# YForensics

YForensics is an offline, read-only evidence review tool for Linux. Give it a file or directory to create a local case, identify the inputs, extract selected observations, and write ranked reports in JSON, Markdown, HTML and PDF. The CLI and React dashboard share the same verification and query code.

**Version 0.1 is a partial implementation.** It supports bounded metadata analysis and reproducible citations. Read [coverage and limitations](TODO.md) and the [security model](SECURITY_MODEL.md) before working with sensitive evidence.

## Quick start

See [installation](INSTALLATION.md) for system requirements, a generated demo and tests. Keep the output directory outside the input tree. Each new analysis needs a fresh case directory.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
yforensics analyze /path/to/evidence --case .yforensics/review --examiner analyst
yforensics serve .yforensics/review
```

Open **http://127.0.0.1:8765** on the analysis computer. The sidebar groups observations by domain and type. Select an item for its source, extraction path, location and citation. Shared identifiers link to other observations. The Coverage view lists skipped work and errors. Reports live under `CASE/reports/`.

## Investigate

```sh
yforensics verify .yforensics/review
yforensics ask .yforensics/review 'What DNS names appear?'
yforensics search .yforensics/review 'type:"auth failure" after:2024-01-01'
yforensics search .yforensics/review 'domain:Network entity:192.0.2.4'
yforensics timeline .yforensics/review
yforensics attack-chain .yforensics/review
yforensics tree .yforensics/review
yforensics audit .yforensics/review
```

Search combines FTS terms or quoted phrases with `id:`, `type:`, `domain:`, `file:` (one-based), `entity:`, `status:`, `exact:`, `regex:`, `after:` (inclusive) and `before:` (exclusive). The question templates in [query.py](yforensics/query.py) also accept “in the first file”, “in the second file” or “in the third file”. Unsupported questions yield insufficient evidence. The UI searches the verified snapshot. CLI searches reopen the originals.

Use `resume CASE` after interruption, `report CASE` to regenerate reports and `evidence CASE` for the inventory. A failed job returns exit code 2 after writing coverage notes. A completed job can still have parser gaps. Preserve the printed audit head separately.

The default profile is `full`. Use `--profile quick` for smaller limits or `--profile deep` for higher ones. For a local training puzzle, use `--mode ctf` with optional `--prefix Team` and then `yforensics flags CASE`. A candidate means a pattern was reproduced, with no external checker or competition submission. The application loads no extensions or AI services.

## What the results mean

- OBSERVED identifies a direct observation. DERIVED marks a deterministic transformation. Both require replay against the original file before indexing.
- WEAK_CORRELATION links exact shared identifiers. An account, host or address can be shared or reused.
- INFERRED marks a hypothesis. The bundled authentication rule reports repeated failure events as a lead, with an alternative explanation and references. Impact and attribution remain undetermined.
- Priority reflects a built-in review order. Confidence is qualitative. Empty results say nothing about unsupported formats or content outside the scan limits.

[Architecture](ARCHITECTURE.md) · [Evidence model](EVIDENCE_MODEL.md) · [Measured results](BENCHMARK_PLAN.md) · [Development log](DEVELOPMENT_LOG.md) · [Roadmap](PROJECT_PLAN.md)
