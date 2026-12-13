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
