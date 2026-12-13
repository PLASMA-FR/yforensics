# Validation history

- Initial storage run with `pytest -q` yielded 2 passed in 0.12s.
- The first archive integration run failed with LookupError because the sandbox prevented loading CP437 lazily. Preloaded codecs. The PDF fixture then exposed a similar issue with pypdf.filters. Preloaded that module too.
- Mixed archive, corruption, sandbox and integrity suite with `pytest -q` yielded 6 passed in 6.59s.

- `pytest -q tests/test_interface.py` yielded 1 passed, 1 warning in 2.75s. Starlette warned about future changes to TestClient's HTTP dependency.
- `npm run build` passed TypeScript checking and bundled the viewer. The first headless check used string evaluation prohibited by CSP. Switched to locator assertions and kept CSP unchanged. Chromium printed "Browser checks passed" for the mixed case at 1360×900 and 390×844.

- Additional tests exposed an overly broad Unicode boundary check and an incorrect test expectation for the worker's member-limit exception. Corrected both and checked offsets for repeated and UTF-16/32 matches. Full suite then yielded 10 passed, 1 warning in 10.04s.
- The development benchmark initially missed a split flag. The rerun reproduced all seven markers. BENCHMARK_PLAN.md describes both runs.
