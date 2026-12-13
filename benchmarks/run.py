"""Small deterministic development benchmark. Run from the repository root."""

import io
import json
import tempfile
import zipfile
from base64 import b32encode, b64encode
from pathlib import Path
from time import perf_counter

from tests.samples import samples
from yforensics.core import analyze, verify
from yforensics.query import answer
from yforensics.reports import write
from yforensics.store import Case


def score(folder):
    source = folder / "input"
    source.mkdir()
    for name, data in samples():
        (source / name).write_bytes(data)
    start = perf_counter()
    case = Case.create(folder / "dfir", source)
    snap = analyze(case)
    reports = write(case, snap)
    duration = perf_counter() - start
    facts = snap["artifacts"]
    expected = {
        "activity.log": "text",
        "dns.pcap": "pcap",
        "dns.pcapng": "pcapng",
        "drive.img": "disk",
        "sample.dmp": "minidump",
        "history.sqlite": "sqlite",
        "note.eml": "text",
        "image.png": "png",
        "report.pdf": "pdf",
        "audio.wav": "wav",
        "empty.elf": "elf",
    }
    formats = {
        Path(snap["files"][a["file"] - 1]["path"]).name: a["value"]
        for a in facts
        if a["kind"] == "format" and not a["path"]
    }
    targets = {
        ("from", "case@example.org"),
        ("to", "review@example.org"),
        ("email", "team@example.org"),
        ("DNS", "demo.example"),
        ("attachment", "summary.txt"),
        ("history host", "demo.example"),
        ("file reference", "summary.txt"),
        ("auth failure", "analyst from 192.0.2.4"),
        ("directory entry", "SUMMARY.TXT"),
    }
    kinds = {k for k, v in targets}
    found = {(a["kind"], a["value"]) for a in facts if a["kind"] in kinds}
    checks = {
        "What DNS names appear?": {"demo.example"},
        "Which sites were visited?": {"demo.example"},
        "What files were transferred?": {"summary.txt"},
        "Which addresses appear?": {"team@example.org"},
        'type:"auth failure"': {"analyst from 192.0.2.4"},
        "type:missing": set(),
        "What flags were found?": set(),
        "Who owns the computer?": set(),
    }
    answers = [
        (answer(case, snap, q)["citations"], correct) for q, correct in checks.items()
    ]
    replayed = {a["id"]: a for a in verify(case)["artifacts"]}
    citations = [a for hits, _ in answers for a in hits]
    (source / "activity.log").write_text("changed")
    rejected = False
    try:
        verify(case)
    except ValueError as exc:
        rejected = "hash mismatch" in str(exc)
    ctf = folder / "flags.zip"
    payloads = [
        b"flag{plain}",
        b64encode(b"CTF{encoded}"),
        b"base32:" + b32encode(b"HTB{thirtytwo}"),
        b"hex:" + b"flag{hexadecimal}".hex().encode(),
        "picoCTF{wide}".encode("utf-16le"),
        b"url:flag%7Bescaped%7D",
        b"synthetic negative",
        b"flag{split\nacross}",
    ]
    expected_flags = {
        "flag{plain}",
        "CTF{encoded}",
        "HTB{thirtytwo}",
        "flag{hexadecimal}",
        "picoCTF{wide}",
        "flag{escaped}",
        "flag{splitacross}",
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for i, data in enumerate(payloads):
            z.writestr(zipfile.ZipInfo(str(i)), data)
    ctf.write_bytes(out.getvalue())
    challenge = analyze(Case.create(folder / "ctf", ctf, "ctf"))
    flags = {a["value"] for a in challenge["artifacts"] if a["domain"] == "Flags"}
    return {
        "dfir_seconds_including_reports": round(duration, 3),
        "file_identification": [
            sum(formats.get(k) == v for k, v in expected.items()),
            len(expected),
        ],
        "unique_observations": {
            "hits": len(targets & found),
            "misses": sorted(targets - found),
            "extra": sorted(found - targets),
        },
        "top_five": [a["kind"] for a in facts[:5]],
        "utc_auth_times": [
            a["timestamp"] for a in facts if a["kind"] == "auth failure"
        ],
        "lead_mappings": [lead["technique"] for lead in snap["leads"]],
        "dns_browser_link": any(
            r["entity"] == "demo.example"
            and {replayed[i]["domain"] for i in r["artifacts"]}
            == {"Network", "Browser"}
            for r in snap["relationships"]
        ),
        "report_formats": sorted(
            p.suffix for p in reports.iterdir() if p.stat().st_size
        ),
        "correct_answer_sets": [
            sum({a["value"] for a in hits} == goal for hits, goal in answers),
            len(answers),
        ],
        "unsupported_answer_values": sum(
            len({a["value"] for a in hits} - goal) for hits, goal in answers
        ),
        "reproduced_citations": [
            sum(replayed.get(a["id"]) == a for a in citations),
            len(citations),
        ],
        "changed_evidence_rejected": rejected,
        "ctf": {
            "hits": len(expected_flags & flags),
            "misses": sorted(expected_flags - flags),
            "extra": sorted(flags - expected_flags),
        },
    }


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        print(json.dumps(score(Path(folder)), indent=2))
