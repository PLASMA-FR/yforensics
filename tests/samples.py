"""Synthetic evidence generated locally, no user files or live traffic."""

import io
import sqlite3
import struct
import wave
import zipfile
from email.message import EmailMessage

import dpkt
from PIL import Image
from reportlab.pdfgen.canvas import Canvas


def pcap(ng=False):
    out = io.BytesIO()
    writer = (dpkt.pcapng if ng else dpkt.pcap).Writer(out)
    dns = dpkt.dns.DNS(id=10, qd=[dpkt.dns.DNS.Q(name="demo.example")])
    udp = dpkt.udp.UDP(sport=10000, dport=53, data=bytes(dns))
    udp.ulen = len(udp)
    ip = dpkt.ip.IP(
        src=bytes([192, 0, 2, 4]), dst=bytes([192, 0, 2, 5]), p=17, data=udp
    )
    writer.writepkt(
        bytes(dpkt.ethernet.Ethernet(src=b"A" * 6, dst=b"B" * 6, data=ip)),
        ts=1700000000,
    )
    return out.getvalue()


def disk():
    raw = bytearray(1440 * 1024)
    struct.pack_into(
        "<3s8sHBHBHHBHHHII",
        raw,
        0,
        b"\xeb\x3c\x90",
        b"MSDOS5.0",
        512,
        1,
        1,
        2,
        224,
        2880,
        240,
        9,
        18,
        2,
        0,
        0,
    )
    raw[54:62] = b"FAT12   "
    raw[510:512] = b"\x55\xaa"
    for off in (512, 5120):
        raw[off : off + 3] = b"\xf0\xff\xff"
    raw[9728:9740] = b"SUMMARY TXT\x20"
    return bytes(raw)


def samples():
    yield (
        "activity.log",
        "".join(
            f"2024-02-01T02:0{i}:00+02:00 Failed password for analyst from 192.0.2.4\n"
            for i in range(3)
        ).encode(),
    )
    yield "dns.pcap", pcap()
    yield "dns.pcapng", pcap(True)
    yield "drive.img", disk()
    yield (
        "sample.dmp",
        struct.pack("<4sIIIIQI", b"MDMP", 42899, 1, 32, 0, 0, 0)
        + struct.pack("<IIII", 3, 4, 44, 0),
    )
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE moz_places(url TEXT,last_visit_date INTEGER)")
    db.execute(
        "INSERT INTO moz_places VALUES('https://demo.example/path?private=omit',1700000000000000)"
    )
    yield "history.sqlite", db.serialize()
    db.close()
    msg = EmailMessage()
    msg["From"] = "case@example.org"
    msg["To"] = "review@example.org"
    msg.set_content("sent summary.txt")
    msg.add_attachment(
        b"note", maintype="text", subtype="plain", filename="summary.txt"
    )
    yield "note.eml", msg.as_bytes()
    out = io.BytesIO()
    im = Image.new("RGB", (30, 30), (50, 80, 100))
    im.save(out, format="PNG")
    yield "image.png", out.getvalue() + b"flag{after_image}"
    out = io.BytesIO()
    c = Canvas(out, invariant=1)
    c.drawString(100, 400, "team@example.org")
    c.save()
    yield "report.pdf", out.getvalue()
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setparams((1, 1, 8000, 0, "NONE", ""))
        w.writeframes(b"\x80" * 800)
    yield "audio.wav", out.getvalue()
    yield (
        "empty.elf",
        struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01",
            1,
            62,
            1,
            0,
            0,
            0,
            0,
            64,
            0,
            0,
            0,
            0,
            0,
        ),
    )


def collection():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for name, data in samples():
            z.writestr(zipfile.ZipInfo(name), data)
    return out.getvalue()
