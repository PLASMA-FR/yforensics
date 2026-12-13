"""Bounded dispatch and in-memory transformations. No extraction to disk."""

import base64
import bz2
import gzip
import hashlib
import io
import lzma
import math
import re
import stat
import tarfile
import zipfile
from collections import Counter
from pathlib import PureWindowsPath
from urllib.parse import unquote_to_bytes

import libarchive

from .model import Artifact, Result

SIGNATURES = {
    b"PK\x03\x04": "zip",
    b"PK\x05\x06": "zip",
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"Rar!": "rar",
    b"\x1f\x8b": "gz",
    b"BZh": "bz2",
    b"\xfd7zXZ\0": "xz",
    b"\x89PNG\r\n\x1a\n": "png",
    b"\xff\xd8\xff": "jpeg",
    b"GIF8": "gif",
    b"BM": "bmp",
    b"II*\0": "tiff",
    b"MM\0*": "tiff",
    b"%PDF-": "pdf",
    b"SQLite format 3\0": "sqlite",
    b"\x7fELF": "elf",
    b"MZ": "pe",
    b"MDMP": "minidump",
    b"fLaC": "flac",
    b"ID3": "mp3",
    b"\x0a\x0d\x0d\x0a": "pcapng",
    b"\xd4\xc3\xb2\xa1": "pcap",
    b"\xa1\xb2\xc3\xd4": "pcap",
    b"\x4d\x3c\xb2\xa1": "pcap",
    b"\xa1\xb2\x3c\x4d": "pcap",
    b"ElfFile\0": "evtx",
    b"\xd0\xcf\x11\xe0": "ole",
    b"EVF\x09": "e01",
    b"{\\rtf": "rtf",
}
ALIASES = {
    "jpg": "jpeg",
    "tif": "tiff",
    "docx": "zip",
    "xlsx": "zip",
    "pptx": "zip",
    "odt": "zip",
    "ods": "zip",
    "odp": "zip",
    "db": "sqlite",
    "sqlite3": "sqlite",
    "dmp": "minidump",
    "exe": "pe",
    "dll": "pe",
    "txt": "text",
    "log": "text",
    "json": "text",
    "eml": "text",
    "pcapng": "pcapng",
    "tgz": "gz",
}
ARCHIVES = {"zip", "tar", "7z", "rar", "gz", "bz2", "xz"}
LIMIT = 16 << 20


def identify(data):
    if data[:4] == b"RIFF":
        return {b"WAVE": "wav", b"WEBP": "webp", b"AVI ": "avi"}.get(data[8:12], "riff")
    if data[4:8] == b"ftyp":
        return "mp4"
    if data[257:262] == b"ustar":
        return "tar"
    for sig, name in SIGNATURES.items():
        if data.startswith(sig):
            return name
    if data[510:512] == b"\x55\xaa" or data[1080:1082] == b"\x53\xef":
        return "disk"
    if data.startswith((b"\xff\xfe", b"\xfe\xff", b"\0\0\xfe\xff")):
        return "text"
    if not data:
        return "empty"
    sample = data[:4096]
    if (
        b"\0" not in sample
        and sum(b < 9 or 13 < b < 32 for b in sample) < len(sample) * 0.02
    ):
        return "text"
    return "binary"


def entropy(data):
    return round(
        -sum(
            (v / len(data)) * math.log2(v / len(data)) for v in Counter(data).values()
        ),
        3,
    )


class Limit(Exception):
    pass


class Scan:
    def __init__(self, mode, profile, prefix, mime):
        self.result = Result()
        self.mode = mode
        self.profile = profile
        self.mime = mime
        self.prefix = prefix
        self.depth = {"quick": 1, "full": 4, "deep": 6}[profile]
        self.remaining = 64 << 20
        self.count = 0
        self.path = ()
        self.seen = set()

    def gap(self, reason):
        msg = " / ".join((*self.path, str(reason)))[:1000]
        if msg not in self.result.gaps and len(self.result.gaps) < 199:
            self.result.gaps.append(msg)

    def engine(self, name):
        if name not in self.result.engines:
            self.result.engines.append(name)

    def emit(
        self, domain, kind, value, location, method, *, derived=False, rank=1, **kwargs
    ):
        if len(self.result.artifacts) >= 2999:
            raise Limit("artifact limit")

        def clean(v):
            return str(v).encode("utf8", "replace").decode()[:500]

        self.result.artifacts.append(
            Artifact(
                domain=domain,
                kind=kind,
                value=clean(value),
                path=self.path,
                location=clean(location),
                method=method,
                status="DERIVED" if derived else "OBSERVED",
                rank=rank,
                **kwargs,
            )
        )

    def child(self, data, label, name=""):
        if len(self.path) >= self.depth:
            self.gap("recursion limit")
            return
        if len(data) > LIMIT or len(data) > self.remaining:
            self.gap("expanded size limit")
            return
        self.remaining -= len(data)
        self.count += 1
        if self.count > 256:
            raise Limit("member count limit")
        old = self.path
        self.path = (*old, label[:240])
        try:
            self.run(data, name)
        finally:
            self.path = old

    def run(self, data, name, stream=None):
        from .engines import dispatch

        kind = identify(data)
        ext = name.lower().split(".")[-1]
        if kind == "binary" and ext in ("dd", "img", "raw"):
            kind = "disk"
        self.engine("triage")
        self.emit("Files", "format", kind, "byte 0", "signature v1", derived=True)
        if self.mime:
            try:
                mime = self.mime.from_buffer(data[:8192])
            except Exception:
                self.gap("libmagic identification failed")
                mime = "unknown"
            self.emit(
                "Files",
                "mime",
                mime,
                "byte 0",
                "libmagic",
                derived=True,
                rank=0,
            )
        expected = ALIASES.get(ext, ext)
        if (
            expected in set(SIGNATURES.values()) | {"text", "tar"}
            and expected != kind
            and kind != "empty"
        ):
            self.emit(
                "Files",
                "mismatch",
                f".{ext} identified as {kind}",
                "byte 0",
                "extension comparison",
                derived=True,
                rank=2,
            )
        if re.search(
            r"[\u202a-\u202e\u2066-\u2069]|\.\w+\.(exe|scr|dll)$", name, re.IGNORECASE
        ):
            self.emit(
                "Files",
                "unusual name",
                name,
                "filename",
                "name rule",
                derived=True,
                rank=2,
            )
        if data:
            windows = [entropy(data[i : i + 4096]) for i in range(0, len(data), 4096)]
            self.emit(
                "Files",
                "entropy",
                f"{entropy(data):.3f} bits/byte, peak {max(windows):.3f}",
                f"peak block at byte {windows.index(max(windows)) * 4096}",
                "Shannon, 4096-byte blocks",
                derived=True,
                rank=0,
            )
        key = hashlib.sha256(data).hexdigest()
        if self.path:
            self.emit(
                "Files",
                "sha256",
                key,
                "entire member",
                "SHA-256",
                derived=True,
                rank=0,
                entities=(key,),
            )
        if key in self.seen:
            self.emit(
                "Files",
                "duplicate",
                key,
                "entire member",
                "SHA-256",
                derived=True,
                entities=(key,),
            )
            self.gap("duplicate content analyzed at first occurrence")
            return
        self.seen.add(key)
        try:
            if kind in ARCHIVES:
                self.archive(data, kind)
            else:
                dispatch(self, data, kind, name, stream)
            if self.mode == "ctf" and kind not in ARCHIVES | {
                "minidump",
                "sqlite",
                "pcap",
                "pcapng",
            }:
                self.flags(data[: data.rfind(b"IEND") + 8] if kind == "png" else data)
            if kind == "text":
                self.decode(data)
            if kind in {"binary", "jpeg", "png", "gif", "pdf", "wav"}:
                pos = data.find(b"PK\x03\x04", 1)
                if pos > 0:
                    self.emit(
                        "Files",
                        "embedded ZIP signature",
                        f"byte {pos}",
                        f"byte {pos}",
                        "signature",
                        rank=2,
                    )
                    self.child(data[pos:], f"ZIP at byte {pos}")
        except Limit:
            raise
        except Exception as exc:
            self.gap(f"{kind} parser failed ({type(exc).__name__})")

    def member(self, name, index, size, opener, packed, unsafe=False):
        if index > 256:
            raise Limit("member count limit")
        path = PureWindowsPath(name)
        if (
            unsafe
            or path.anchor
            or ".." in path.parts
            or ":" in name
            or "\0" in name
            or len(name) > 220
        ):
            self.gap(f"entry {index} unsafe name or link refused")
            return
        loc = f"entry {index}"
        self.emit(
            "Archives", "member", name, loc, "archive directory", entities=(path.name,)
        )
        if name.lower().endswith("vbaproject.bin"):
            self.emit(
                "Documents", "macro container", name, loc, "OOXML filename", rank=2
            )
        if size is not None and (
            size > min(LIMIT, self.remaining) or size > max(1, packed) * 100
        ):
            self.gap(f"{loc} size or compression ratio limit")
            return
        with opener() as f:
            data = f.read(min(LIMIT, self.remaining, 100 * max(1, packed)) + 1)
        if len(data) > 100 * max(1, packed):
            raise Limit("compression ratio limit")
        self.child(data, f"{loc} {name}", name)

    def archive(self, data, kind):
        self.engine("archives")
        buf = io.BytesIO(data)
        if kind == "zip":
            with zipfile.ZipFile(buf) as z:
                if z.comment:
                    self.emit(
                        "Archives",
                        "ZIP comment length",
                        f"{len(z.comment)} bytes",
                        "end of central directory",
                        "zipfile",
                        derived=True,
                    )
                    if self.mode == "ctf":
                        self.child(z.comment, "ZIP comment")
                for i, m in enumerate(z.infolist(), 1):
                    if i > 256:
                        raise Limit("member count limit")
                    if m.is_dir():
                        continue
                    if m.flag_bits & 1:
                        self.gap(f"entry {i} encrypted, skipped")
                        continue
                    mode = stat.S_IFMT(m.external_attr >> 16)
                    self.member(
                        m.filename,
                        i,
                        m.file_size,
                        lambda m=m: z.open(m),
                        m.compress_size,
                        mode not in (0, stat.S_IFREG),
                    )
        elif kind == "tar":
            with tarfile.open(fileobj=buf, mode="r:") as tar:
                for i, m in enumerate(tar, 1):
                    if i > 256:
                        raise Limit("member count limit")
                    if not m.isdir():
                        self.member(
                            m.name,
                            i,
                            m.size,
                            lambda m=m: tar.extractfile(m),
                            len(data),
                            not m.isfile(),
                        )
        elif kind in {"gz", "bz2", "xz"}:
            cls = {"gz": gzip.GzipFile, "bz2": bz2.BZ2File, "xz": lzma.LZMAFile}[kind]
            self.member(
                "expanded",
                1,
                None,
                lambda: cls(fileobj=buf) if kind == "gz" else cls(buf),
                len(data),
            )
        else:
            with libarchive.memory_reader(data) as archive:
                for i, m in enumerate(archive, 1):
                    if i > 256:
                        raise Limit("member count limit")
                    if m.isdir:
                        continue

                    def read(m=m):
                        out = io.BytesIO()
                        for block in m.get_blocks():
                            if out.tell() + len(block) > min(
                                LIMIT, self.remaining, 100 * len(data)
                            ):
                                raise Limit("archive expansion limit")
                            out.write(block)
                        out.seek(0)
                        return out

                    self.member(
                        str(m.pathname),
                        i,
                        m.size,
                        read,
                        len(data),
                        not m.isfile or bool(m.linkpath),
                    )

    def flags(self, data):
        self.engine("CTF pattern match")
        prefixes = "flag|ctf|htb|picoctf"
        if self.prefix:
            prefixes += "|" + re.escape(self.prefix)
        matches = {}
        # Byte-oriented matching keeps offsets exact even on broken encodings.
        for encoding in ("latin1", "utf-16le", "utf-16be", "utf-32le", "utf-32be"):
            if encoding != "latin1" and b"\0" not in data:
                continue

            def unit(expr, encoding=encoding):
                n = len("x".encode(encoding)) - 1
                return b"\0" * n + expr if encoding.endswith("be") else expr + b"\0" * n

            options = [
                b"".join(unit(re.escape(bytes([x]))) for x in prefix.encode("ascii"))
                for prefix in prefixes.split("|")
            ]
            start = b"(?:" + b"|".join(options) + b")" + unit(rb"\{")
            symbol = b"(?:" + unit(rb"[a-zA-Z0-9_ .!@+:/=-]") + b")"
            newline = b"(?:" + unit(rb"\r") + b")?" + unit(rb"\n")
            end = unit(rb"\}")
            pattern = re.compile(
                start + symbol + b"{1,120}(?:" + newline + symbol + b"{1,120})?" + end,
                re.I,
            )
            for hit in pattern.finditer(data):
                width = len("x".encode(encoding))
                prev = data[max(0, hit.start() - width) : hit.start()].decode(
                    encoding, "ignore"
                )
                if prev and prev.isascii() and (prev.isalnum() or prev == "_"):
                    continue
                raw = hit[0].decode(encoding)
                value = raw.replace("\r", "").replace("\n", "")
                if len(value.split("{", 1)[1]) > 121:
                    continue
                # Opposite endianness can also match a one-byte-shifted span.
                anchor = hit.start() + (width - 1 if encoding.endswith("be") else 0)
                key = (anchor, value)
                candidate = (hit.start() % width, hit.start(), encoding, value != raw)
                if key not in matches or candidate < matches[key]:
                    matches[key] = candidate
                if len(matches) > 3000:
                    raise Limit("flag match limit")
        for (_, value), (_, offset, encoding, split) in sorted(matches.items()):
            self.emit(
                "Flags",
                "flag candidate",
                value,
                f"byte {offset}",
                f"format match {encoding}" + (", join one line break" if split else ""),
                rank=3,
                derived=split,
            )

    def decode(self, data):
        if len(data) > 2 << 20:
            self.gap("text transform limit")
            return
        for m in re.finditer(
            rb"(?im)^(?:(base64|base32|hex|url)[:=] *)?([!-~]{8,65536})\r?$", data
        ):
            label, raw = m.groups()
            fmt = (label or b"base64").lower()
            try:
                if fmt == b"hex":
                    out = bytes.fromhex(raw.decode())
                elif fmt == b"url":
                    out = unquote_to_bytes(raw)
                elif fmt == b"base32":
                    out = base64.b32decode(raw)
                else:
                    out = base64.b64decode(raw, validate=True)
            except ValueError:
                continue
            if not label and identify(out) == "binary":
                continue
            if out != raw:
                self.engine("encoding")
                self.child(out, f"{fmt.decode()} at byte {m.start(2)}")
