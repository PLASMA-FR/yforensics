import base64
import io
import subprocess
import sys
import zipfile

import pytest

from yforensics.core import analyze, verify
from yforensics.store import Case


def archive(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


def test_sandbox():
    code = """from yforensics.sandbox import restrict
import os,socket
restrict()
for fn in (lambda:open('/etc/hosts'),socket.socket,os.fork):
    try:fn()
    except PermissionError:continue
    raise AssertionError
"""
    subprocess.run([sys.executable, "-I", "-c", code], check=True, timeout=5)


def test_nested(tmp_path):
    src = tmp_path / "a.zip"
    sym = zipfile.ZipInfo("link")
    sym.external_attr = 0o120777 << 16
    src.write_bytes(
        archive(
            [
                ("../out", "bad"),
                ("/abs", "bad"),
                (sym, "target"),
                ("large", "a" * 200000),
                ("inner.zip", archive([("a.txt", base64.b64encode(b"flag{case_9}"))])),
            ]
        )
    )
    case = Case.create(tmp_path / "case", src, "ctf")
    case.db.execute("UPDATE jobs SET state='running'")
    case.db.commit()
    report = analyze(case)
    gaps = report["files"][0]["gaps"]
    assert sum("unsafe" in g for g in gaps) == 3, gaps
    assert any("ratio" in g for g in gaps)
    a = report["artifacts"][0]
    assert a["value"] == "flag{case_9}" and len(a["path"]) == 3
    assert not (tmp_path / "out").exists()
    assert verify(case)["artifacts"] == report["artifacts"]
    case.db.execute("UPDATE artifacts SET data='{}'")
    with pytest.raises(ValueError, match="index"):
        verify(case)
    src.write_bytes(b"changed")
    with pytest.raises(ValueError, match="hash mismatch"):
        verify(case)
    assert not analyze(case)["artifacts"]


def test_corrupt(tmp_path):
    src = tmp_path / "bad.zip"
    src.write_bytes(b"PK\x03\x04not-a-zip")
    report = analyze(Case.create(tmp_path / "case", src))
    assert "BadZipFile" in str(report["files"][0]["gaps"])
