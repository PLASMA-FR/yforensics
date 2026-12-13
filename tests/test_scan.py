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


def test_ctf_locations():
    from yforensics.scan import Scan

    s = Scan("ctf", "full", "Team", None)
    s.flags(b"flag{abc}\nflag{abc}\nTeam{long\r\nvalue}\nnotflag{bad}")
    assert [a.location for a in s.result.artifacts] == ["byte 0", "byte 10", "byte 20"]
    assert s.result.artifacts[-1].status == "DERIVED"
    for enc in ["utf-16le", "utf-16be", "utf-32be", "utf-32le"]:
        scan = Scan("ctf", "full", "", None)
        scan.flags(b"\x01\x02\x03" + "CTF{wide}".encode(enc))
        assert any(
            a.location == "byte 3" and a.value == "CTF{wide}"
            for a in scan.result.artifacts
        )


def test_depth_count_and_encryption():
    from yforensics.scan import Scan

    s = Scan("dfir", "quick", "", None)
    s.run(archive([("inner", archive([("a", b"flag{ignored}")]))]), "a.zip")
    assert "recursion limit" in str(s.result.gaps)
    s = Scan("dfir", "full", "", None)
    from yforensics.scan import Limit

    with pytest.raises(Limit, match="member count"):
        s.run(archive([(str(i), b"x") for i in range(257)]), "a.zip")
    assert any(a.kind == "duplicate" for a in s.result.artifacts)
    # Set encryption bit in the central directory without making a secret.
    data = bytearray(archive([("a", "skip")]))
    data[data.index(b"PK\x01\x02") + 8] |= 1
    s = Scan("dfir", "full", "", None)
    s.run(bytes(data), "locked.zip")
    assert any("encrypted" in msg for msg in s.result.gaps)
