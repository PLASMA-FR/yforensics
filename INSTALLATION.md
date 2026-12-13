# Install and verify

Use a trusted Linux workstation with Python 3.11 or newer, SQLite built with FTS5 and deserialize support, libseccomp.so.2, libarchive.so and libmagic.so.1. Debian packages for the native libraries include libseccomp2, libarchive13 or libarchive13t64, and libmagic1 or libmagic1t64. The tested environment is listed in TOOL_INVENTORY.md. Linux x86-64 is tested. The sandbox also recognizes aarch64, which is untested. The application fails closed when the worker cannot start.

From the repository root, use a fresh virtual environment. Python package installation requires a package index or a local wheelhouse. Analysis runs offline. The compiled dashboard is included.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install '.[test]'
python -m pip check
python -m pytest -q
yforensics tools
```

Try a case using the synthetic test collection. Keep the case outside the evidence directory, and choose a new case name on subsequent runs.

```sh
python -c "from tests.samples import collection; from pathlib import Path; Path('demo.zip').write_bytes(collection())"
yforensics analyze demo.zip --mode ctf --case .yforensics/demo
yforensics verify .yforensics/demo
yforensics ask .yforensics/demo 'What DNS names appear?'
yforensics serve .yforensics/demo
```

Open http://127.0.0.1:8765 on the same computer. Stop with Ctrl+C. The viewer checks the source again on startup and holds that snapshot for its lifetime. Restart after other commands update the case.

For development, install with `python -m pip install -e '.[test]'`. Rebuild the bundled viewer using Node.js 24 and npm 11 from the frontend directory.

```sh
cd frontend
npm ci
npm run build
```

A non-editable Python installation needs reinstallation after rebuilding. If a worker exits unexpectedly, check the native dependencies and sandbox support, then review the coverage notes. Never disable confinement to make an input parse.
