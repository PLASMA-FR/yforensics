"""Single-use parser process. stdin is the only evidence descriptor."""

import json
import os
import sys

import magic
import pypdf.filters  # noqa: F401

from . import engines  # noqa: F401
from .sandbox import restrict
from .scan import Limit, Scan


def main():
    mode, profile, prefix, name = sys.argv[1:]
    try:
        mime = magic.Magic(mime=True)
    except Exception:
        mime = None
    import codecs

    for enc in [
        "cp437",
        "cp1252",
        "utf-8-sig",
        "utf-16le",
        "utf-16be",
        "utf-32le",
        "utf-32be",
        "utf-16",
        "utf-32",
        "idna",
        "ascii",
        "latin1",
        "unicode_escape",
    ]:
        codecs.lookup(enc)
    restrict()
    scan = Scan(mode, profile, prefix, mime)
    if not mime:
        scan.gap("libmagic unavailable")
    capacity = {"quick": 1, "full": 16, "deep": 64}[profile] << 20
    stream = sys.stdin.buffer
    if os.fstat(stream.fileno()).st_size > capacity:
        scan.gap(
            f"prefix analysis limited to {capacity} bytes, disk directory readers can seek beyond prefix"
        )
    try:
        data = stream.read(capacity)
        stream.seek(0)
        scan.run(data, name, stream)
    except Limit as exc:
        scan.gap(str(exc))
    print(json.dumps(scan.result.model_dump(), allow_nan=False))


if __name__ == "__main__":
    main()
