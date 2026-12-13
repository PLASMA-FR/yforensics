"""Metadata and event extractors. Each emitter cites its logical record."""

import io
import ipaddress
import re
import sqlite3
import struct
import wave
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime

import dpkt
import mutagen
import pefile
from defusedxml import ElementTree
from dissect.extfs import ExtFS
from dissect.fat import FATFS
from dissect.ntfs import NTFS
from dissect.volume.disk import Disk
from elftools.elf.elffile import ELFFile
from PIL import Image
from pypdf import PdfReader

Image.init()
Image.MAX_IMAGE_PIXELS = 20000000
EMAIL = re.compile(r"[a-z0-9._+%-]{1,64}@[a-z0-9.-]{1,160}\.[a-z]{2,20}", re.IGNORECASE)
STAMP = re.compile(
    r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:?\d\d)?"
)
AUTH = re.compile(
    r"\b(Failed|Accepted) password for (?:invalid user )?([\w.-]{1,64}) from ([\da-fA-F.:]+)"
)
IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")


def when(raw, dt):
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dict(
        original_time=str(raw),
        timestamp=dt.astimezone(UTC).isoformat(timespec="microseconds"),
    )


def text(s, data, name):
    s.engine("text and logs")
    if data.startswith((b"\xff\xfe\0\0", b"\0\0\xfe\xff")):
        enc = "utf-32"
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        enc = "utf-16"
    else:
        enc = "utf-8-sig"
    try:
        body = data.decode(enc)
    except UnicodeError:
        s.gap("text decoded with Latin-1 fallback")
        body = data.decode("latin1")
    if name.lower().endswith(".eml") or re.search(r"(?im)^from: .+@", body[:8192]):
        mail(s, data)
        return
    if name.endswith(".xml") and body.lstrip().startswith("<"):
        root = ElementTree.fromstring(data)
        s.engine("XML")
        s.emit("Documents", "root element", root.tag, "document root", "defusedxml")
        body = "\n".join(root.itertext())
    lines(s, body, "line", enc)


def lines(s, body, source, tool):
    for i, line in enumerate(io.StringIO(body), 1):
        loc = f"{source} {i}"
        if len(line) > 8192:
            s.gap("long lines truncated to 8192 characters")
            line = line[:8192]
        if re.search(
            r"(?i)\b(?:secret|token|cookie|authorization|pass(?:word|wd)?|otp|api[_-]?key)\s*[:=]",
            line,
        ):
            continue
        t = {}
        if match := STAMP.search(line):
            try:
                t = when(match[0], datetime.fromisoformat(match[0]))
            except ValueError:
                s.gap(f"{loc} invalid time")
        auth = AUTH.search(line)
        if auth:
            state, user, addr = auth.groups()
            try:
                addr = str(ipaddress.ip_address(addr))
            except ValueError:
                continue
            s.emit(
                "Logs",
                "auth failure" if state == "Failed" else "auth success",
                f"{user} from {addr}",
                loc,
                tool + " auth pattern",
                entities=(user, addr),
                rank=2 if state == "Failed" else 1,
                **t,
            )
        elif t:
            s.emit(
                "Logs", "timestamp", t["original_time"], loc, tool + " ISO 8601", **t
            )
        for hit in EMAIL.finditer(line):
            s.emit(
                "Identities",
                "email",
                hit[0],
                f"{loc}, column {hit.start() + 1}",
                tool + " email pattern",
                entities=(hit[0],),
                **t,
            )
        for hit in IP.finditer(line):
            try:
                addr = str(ipaddress.ip_address(hit[0]))
            except ValueError:
                continue
            s.emit(
                "Indicators",
                "IP",
                addr,
                f"{loc}, column {hit.start() + 1}",
                tool + " ipaddress",
                entities=(addr,),
                **t,
            )
        for hit in re.finditer(
            r"\b(?:sent|received|downloaded|uploaded) (?:file )?([\w.-]{1,120}\.\w{1,10})\b",
            line,
            re.IGNORECASE,
        ):
            s.emit(
                "Transfers",
                "file reference",
                hit[1],
                loc,
                tool + " transfer phrase",
                entities=(hit[1],),
                **t,
            )


def mail(s, data):
    s.engine("email")
    msg = BytesParser(policy=policy.default).parsebytes(data)
    t = {}
    if msg.get("date"):
        try:
            t = when(msg["date"], parsedate_to_datetime(msg["date"]))
        except (TypeError, ValueError):
            s.gap("invalid message date")
    addresses = []
    for key in ("From", "To", "Cc"):
        for _, addr in getaddresses(msg.get_all(key, [])):
            if EMAIL.fullmatch(addr):
                addresses.append(addr)
                s.emit(
                    "Communications",
                    key.lower(),
                    addr,
                    key + " header",
                    "email.parser",
                    entities=(addr,),
                    **t,
                )
    for i, part in enumerate(msg.walk(), 1):
        if name := part.get_filename():
            s.emit(
                "Transfers",
                "attachment",
                name,
                f"MIME part {i}",
                "email.parser",
                entities=tuple(addresses[:8] + [name]),
                rank=2,
                **t,
            )
            if payload := part.get_payload(decode=True):
                s.child(payload, f"MIME part {i}", name)
        elif part.get_content_type() == "text/plain":
            lines(s, part.get_content(), f"MIME part {i} line", "email.parser")


def network(s, data, kind):
    s.engine("packet metadata")
    reader = (dpkt.pcap.Reader if kind == "pcap" else dpkt.pcapng.Reader)(
        io.BytesIO(data)
    )
    if reader.datalink() != dpkt.pcap.DLT_EN10MB:
        s.gap("only Ethernet link type supported")
        return
    s.gap("packet headers and DNS names only, no stream or payload recovery")
    for i, (stamp, raw) in enumerate(reader, 1):
        loc = f"packet {i}"
        try:
            ip = dpkt.ethernet.Ethernet(raw).data
            if not isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6, dpkt.arp.ARP)):
                s.gap("non-IP frames skipped")
                continue
            arp = isinstance(ip, dpkt.arp.ARP)
            a, b = [
                str(ipaddress.ip_address(x))
                for x in ((ip.spa, ip.tpa) if arp else (ip.src, ip.dst))
            ]
            layer = ip.data
            proto = "ARP" if arp else type(layer).__name__.upper()
            pair = f"{a} → {b}"
            if isinstance(layer, (dpkt.tcp.TCP, dpkt.udp.UDP)):
                pair = f"{a}:{layer.sport} → {b}:{layer.dport}"
            t = when(stamp, datetime.fromtimestamp(float(stamp), UTC))
            s.emit("Network", proto, pair, loc, "dpkt Ethernet", entities=(a, b), **t)
            if proto == "UDP" and 53 in (layer.sport, layer.dport):
                for q in dpkt.dns.DNS(layer.data).qd:
                    s.emit(
                        "Network",
                        "DNS",
                        q.name,
                        loc,
                        "dpkt DNS question",
                        entities=(a, b, q.name),
                        **t,
                    )
        except (dpkt.Error, ValueError, IndexError, TypeError, struct.error):
            s.gap(f"{loc} malformed")


def database(s, data):
    s.engine("SQLite")
    db = sqlite3.connect(":memory:")
    try:
        db.deserialize(data)
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        tables = set()
        for schema, name, kind, n, *_ in db.execute("PRAGMA table_list"):
            if schema == "main" and kind == "table" and not name.startswith("sqlite_"):
                tables.add(name)
                s.emit(
                    "Databases",
                    "table",
                    f"{name} ({n} columns)",
                    "sqlite_schema",
                    "SQLite table_list",
                )
        for table, field, epoch in (
            ("urls", "last_visit_time", 1601),
            ("moz_places", "last_visit_date", 1970),
        ):
            if table not in tables:
                continue
            s.engine("browser history")
            from urllib.parse import urlsplit

            for row, url, stamp in db.execute(
                f"SELECT rowid,substr(url,1,2048),{field} FROM {table}"
            ):
                try:
                    host = urlsplit(url).hostname
                    if not host:
                        continue
                    dt = datetime(epoch, 1, 1, tzinfo=UTC) + timedelta(
                        microseconds=stamp
                    )
                    s.emit(
                        "Browser",
                        "history host",
                        host,
                        f"{table} row {row}",
                        "SQLite URL hostname",
                        entities=(host,),
                        **when(stamp, dt),
                    )
                except (ValueError, TypeError, OverflowError):
                    s.gap(f"invalid {table} row {row}")
        s.gap("schema and browser history hosts only, no WAL or deleted rows")
    finally:
        db.close()


def media(s, data, kind):
    buf = io.BytesIO(data)
    if kind in {"jpeg", "png", "gif", "bmp", "tiff", "webp"}:
        s.engine("image metadata")
        with Image.open(buf) as im:
            s.emit(
                "Images",
                "dimensions",
                f"{im.width} × {im.height} {im.mode}",
                "header",
                "Pillow",
            )
            for key in (271, 272, 306, 36867):
                if val := im.getexif().get(key):
                    s.emit("Images", "EXIF", val, f"tag {key}", "Pillow")
            if kind != "png":
                im.verify()
        end = (
            data.rfind(b"IEND\xaeB\x60\x82") + 8
            if kind == "png"
            else data.rfind(b"\xff\xd9") + 2
            if kind == "jpeg"
            else len(data)
        )
        if kind == "png":
            with Image.open(buf) as im:
                im.verify()
        if 8 <= end < len(data):
            s.emit(
                "Images",
                "trailing data",
                f"{len(data) - end} bytes",
                f"byte {end}",
                "end marker",
                derived=True,
                rank=2,
            )
            s.child(data[end:], f"trailer at byte {end}")
        if s.mode == "ctf" and kind == "png":
            with Image.open(buf) as im:
                if im.width * im.height <= 1000000:
                    raw = im.convert("RGB").tobytes()
                    out = bytes(
                        sum((v & 1) << (7 - j) for j, v in enumerate(raw[i : i + 8]))
                        for i in range(0, len(raw) - 7, 8)
                    )
                    old = s.path
                    s.path = (*old, "RGB LSB consecutive, MSB first")
                    try:
                        s.flags(out)
                    finally:
                        s.path = old
                else:
                    s.gap("LSB pixel limit")
    elif kind == "wav":
        s.engine("audio")
        with wave.open(buf) as w:
            s.emit(
                "Media",
                "WAV",
                f"{w.getnchannels()} channels, {w.getframerate()} Hz, {w.getnframes()} frames",
                "fmt chunk",
                "wave",
            )
    else:
        s.engine("media")
        info = mutagen.File(buf)
        if info is None:
            s.gap("unsupported media container")
        else:
            s.emit(
                "Media",
                "duration",
                f"{info.info.length:.3f} seconds",
                "stream header",
                "mutagen",
                derived=True,
            )


def document(s, data):
    s.engine("PDF")
    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted:
        s.gap("encrypted PDF skipped")
        return
    s.emit(
        "Documents", "page count", len(reader.pages), "page tree", "pypdf", derived=True
    )
    for i, page in enumerate(reader.pages, 1):
        if i > 100:
            s.gap("PDF page limit")
            break
        lines(s, page.extract_text(), f"page {i} line", "pypdf")
    for i, a in enumerate(reader.attachment_list, 1):
        s.emit("Documents", "embedded file", a.name, f"attachment {i}", "pypdf", rank=2)
        s.child(a.content, f"PDF attachment {i}", a.name)


def memory(s, data):
    s.engine("minidump directory")
    count, offset = struct.unpack_from("<II", data, 8)
    if count > 1024 or offset < 32:
        raise ValueError
    for i in range(count):
        kind, size, pos = struct.unpack_from("<III", data, offset + 12 * i)
        if pos + size > len(data):
            raise ValueError
        s.emit(
            "Memory",
            "stream",
            f"type {kind}, {size} bytes",
            f"byte {offset + 12 * i}",
            "MINIDUMP_DIRECTORY",
        )
        if kind in (3, 4, 5) and size >= 4:
            n = struct.unpack_from("<I", data, pos)[0]
            if n * {3: 48, 4: 108, 5: 16}[kind] + 4 > size:
                raise ValueError
            s.emit(
                "Memory",
                {3: "threads", 4: "modules", 5: "memory ranges"}[kind],
                n,
                f"byte {pos}",
                "MINIDUMP stream count",
            )
    s.gap("minidump structure only, no process memory contents")


def disk(s, data, stream):
    s.engine("disk layout")
    buf = stream or io.BytesIO(data)
    buf.seek(0)
    try:
        parts = Disk(buf).partitions
    except Exception:
        parts = []
    volumes = []
    for p in parts[:32]:
        loc = f"partition {p.number} at byte {p.offset}"
        s.emit("Disk", "partition", f"{p.size} bytes", loc, "dissect.volume")
        volumes.append((p.open(), loc))
    if not volumes:
        volumes = [(buf, "volume at byte 0")]
    for f, loc in volumes:
        f.seek(0)
        header = f.read(2048)
        f.seek(0)
        if header[3:11] == b"NTFS    ":
            root = NTFS(f).mft.root
            fmt = "NTFS"
            entries = root.iterdir(dereference=True)
        elif header[1080:1082] == b"\x53\xef":
            fmt = "EXT"
            entries = ExtFS(f).root.iterdir()
        elif b"FAT" in header[:90]:
            fmt = "FAT"
            entries = FATFS(f).root.iterdir()
        else:
            s.gap(loc + " unsupported filesystem")
            continue
        s.emit("Disk", "filesystem", fmt, loc, "dissect")
        for i, item in enumerate(entries, 1):
            name = item.filename if fmt == "NTFS" else item.name
            if name and name not in (".", ".."):
                s.emit(
                    "Disk",
                    "directory entry",
                    name,
                    f"{loc}, root entry {i}",
                    "dissect " + fmt,
                    entities=(name,),
                )
    s.gap("root directory only, no deleted file recovery")


def executable(s, data, kind):
    s.engine("executable headers")
    if kind == "elf":
        binary = ELFFile(io.BytesIO(data))
        arch = binary.get_machine_arch()
        sections = [x.name for x in binary.iter_sections()]
    else:
        binary = pefile.PE(data=data, fast_load=True)
        arch = hex(binary.FILE_HEADER.Machine)
        sections = [
            x.Name.rstrip(b"\0").decode("ascii", "replace") for x in binary.sections
        ]
    s.emit("Executables", "architecture", arch, "header", kind + " header")
    for i, name in enumerate(sections):
        s.emit("Executables", "section", name, f"section {i}", kind + " section table")
    s.gap("static headers only, no execution or malware verdict")


def dispatch(s, data, kind, name, stream):
    if kind in ("pcap", "pcapng"):
        network(s, data, kind)
    elif kind == "text":
        text(s, data, name)
    elif kind == "sqlite":
        database(s, data)
    elif kind == "pdf":
        document(s, data)
    elif kind in (
        "jpeg",
        "png",
        "gif",
        "bmp",
        "tiff",
        "webp",
        "mp3",
        "wav",
        "mp4",
        "flac",
    ):
        media(s, data, kind)
    elif kind == "minidump":
        memory(s, data)
    elif kind == "disk":
        disk(s, data, stream)
    elif kind in ("pe", "elf"):
        executable(s, data, kind)
    else:
        s.gap(f"{kind} input, identification only")
