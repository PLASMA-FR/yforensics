from yforensics.core import analyze, correlate
from yforensics.store import Case

from .samples import collection


def test_domains(tmp_path):
    src = tmp_path / "mixed.zip"
    src.write_bytes(collection())
    out = analyze(Case.create(tmp_path / "case", src, "ctf"))
    pairs = {(a["kind"], a["value"]) for a in out["artifacts"]}
    assert {
        ("email", "team@example.org"),
        ("attachment", "summary.txt"),
        ("architecture", "x64"),
        ("history host", "demo.example"),
        ("threads", "0"),
        ("directory entry", "SUMMARY.TXT"),
        ("DNS", "demo.example"),
        ("flag candidate", "flag{after_image}"),
        ("WAV", "1 channels, 8000 Hz, 800 frames"),
        ("dimensions", "30 × 30 RGB"),
    } <= pairs, out["files"][0]["gaps"]
    assert "failed" not in str(out["files"][0]["gaps"])
    assert "private=omit" not in str(out)
    assert len([a for a in out["artifacts"] if a["kind"] == "DNS"]) == 2
    assert out["leads"][0]["technique"] == "T1110.001"
    assert any(g["entity"] == "demo.example" for g in out["relationships"])
    assert len(out["timeline"]) == 11
    failures = [a for a in out["artifacts"] if a["kind"] == "auth failure"]
    assert not correlate(failures[:2])[1]
    assert not correlate(failures[:2] + [failures[0]])[1]


def test_transform_formats(tmp_path):
    import bz2
    import gzip
    import io
    import lzma
    import tarfile
    import zipfile

    from PIL import Image

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        item = tarfile.TarInfo("text")
        content = b"flag{archived}"
        item.size = len(content)
        tar.addfile(item, io.BytesIO(content))
    img = Image.new("RGB", (20, 20))
    raw = bytearray(img.tobytes())
    bits = "".join(format(x, "08b") for x in b"flag{pixels}")
    for i, v in enumerate(bits):
        raw[i] = int(v)
    out = io.BytesIO()
    Image.frombytes("RGB", img.size, bytes(raw)).save(out, "PNG")
    src = tmp_path / "formats.zip"
    with zipfile.ZipFile(src, "w") as z:
        z.writestr("data.tar", buf.getvalue())
        z.writestr("test.gz", gzip.compress(b"flag{gzip}"))
        z.writestr("test.bz2", bz2.compress(b"flag{bzip}"))
        z.writestr("test.xz", lzma.compress(b"flag{xz}"))
        z.writestr("pixels.png", out.getvalue())
        z.writestr("data.xml", b"<doc>demo@example.org</doc>")
        z.comment = b"flag{comment}"
    result = analyze(Case.create(tmp_path / "case", src, "ctf"))
    flags = {a["value"] for a in result["artifacts"] if a["domain"] == "Flags"}
    assert flags == {
        "flag{gzip}",
        "flag{bzip}",
        "flag{xz}",
        "flag{archived}",
        "flag{pixels}",
        "flag{comment}",
    }, result["files"][0]["gaps"]
    assert any(a["value"] == "demo@example.org" for a in result["artifacts"])
