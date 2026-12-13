import json

import pytest
from fastapi.testclient import TestClient
from pypdf import PdfReader
from typer.testing import CliRunner

from yforensics.cli import app
from yforensics.core import snapshot
from yforensics.query import query
from yforensics.store import Case
from yforensics.web import make_app


def test_review(tmp_path):
    src = tmp_path / "activity.log"
    src.write_text(
        "2026-01-01T01:00:00+01:00 sent memo.pdf to case@example.org\nflag{not_indexed}\n"
    )
    root = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["analyze", str(src), "--case", str(root), "--examiner", "<script>"]
    )
    assert result.exit_code == 0, result.output
    assert "Key findings" in result.output
    reports = root / "reports"
    snap = json.loads((reports / "report.json").read_text())
    assert "flag{" not in str(snap)
    assert "<script>" not in (reports / "report.html").read_text()
    assert "Key findings" in (reports / "report.md").read_text()
    assert "memo.pdf" in PdfReader(reports / "report.pdf").pages[0].extract_text()
    case = Case(root)
    snap = snapshot(case)
    for q in [
        '"memo.pdf"',
        'file:1 type:"file reference" after:2026-01-01',
        "regex:memo",
        "What files were transferred in the first file?",
    ]:
        assert query(case, snap, q)[0]["value"] == "memo.pdf"
    assert not query(case, snap, "Which sites were visited?")
    assert not query(case, snap, "before:2026-01-01")
    with pytest.raises(ValueError):
        query(case, snap, "unsupported:field")
    client = TestClient(make_app(root), base_url="http://127.0.0.1:8765")
    assert client.get("/api/case", headers={"Host": "evil.example"}).status_code == 403
    assert (
        client.get("/api/case", headers={"Origin": "https://evil.example"}).status_code
        == 403
    )
    assert client.get("/api/case").json()["events"] == 3
    hit = client.post("/api/query", json={"expression": "domain:Transfers"}).json()[
        "citations"
    ][0]
    assert client.get("/api/artifacts/" + hit["id"]).json() == hit
    assert client.get("/reports/pdf").content.startswith(b"%PDF")
    assert client.get("/reports/sqlite").status_code == 404
