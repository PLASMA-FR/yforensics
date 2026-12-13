# Validation history

- Initial storage run with `pytest -q` yielded 2 passed in 0.12s.
- The first archive integration run failed with LookupError because the sandbox prevented loading CP437 lazily. Preloaded codecs. The PDF fixture then exposed a similar issue with pypdf.filters. Preloaded that module too.
- Mixed archive, corruption, sandbox and integrity suite with `pytest -q` yielded 6 passed in 6.59s.
