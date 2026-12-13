"""Generate four representations from one verified case snapshot."""

import html
import json
import os
import tempfile
import textwrap
from pathlib import Path

from reportlab.pdfgen.canvas import Canvas


def ref(a):
    return f"[{a['id']}] file {a['file']} / " + " / ".join([*a["path"], a["location"]])


def line(a):
    return f"{a['status']} · {a['kind']} · {a['value']} | {ref(a)} | {a['method']}"


def sections(s):
    artifacts = s["artifacts"]
    index = {a["id"]: a for a in artifacts}
    yield "Key findings", [line(a) for a in artifacts[:15]] or ["Insufficient evidence"]
    yield (
        "Scope and method",
        [
            f"{len(s['files'])} inputs, {len(artifacts)} reproduced observations, {len(s['leads'])} leads",
            f"{s['case']['mode'].upper()} · {s['case']['profile']} · {s['generated']}",
            f"Examiner {s['case']['examiner']}",
            "Ranked by review priority. Replay verifies extraction. Authenticity and impact require independent review.",
            "Only selected metadata and supported patterns are indexed. Times use UTC when no zone is given.",
        ],
    )
    yield (
        "Coverage and gaps",
        [
            f"File {f['id']} · {f['state']} · "
            + ", ".join(f["engines"])
            + " | "
            + (" • ".join(f["gaps"]) or "No parser errors recorded")
            for f in s["files"]
        ],
    )
    yield (
        "Evidence inventory",
        [
            f"File {f['id']} · {f['path']} · {f['size']} bytes · SHA-256 {f['sha256']} · SHA-512 {f['sha512']}"
            + (f" · duplicate of {f['duplicate_of']}" if f["duplicate_of"] else "")
            for f in s["files"]
        ],
    )
    yield (
        "Interpretation and ATT&CK",
        [
            f"{lead['status']} · {lead['classification']} · {lead['technique']} ({lead['mapping']}) · {lead['basis']} · Alternative explanation: {lead['alternative']} · Missing: {lead['missing']} · "
            + ", ".join(lead["artifacts"])
            for lead in s["leads"]
        ]
        or ["Insufficient evidence for a classification"],
    )
    yield (
        "Timeline in UTC",
        [
            f"{index[i]['timestamp']} ({index[i]['original_time']}) · " + line(index[i])
            for i in s["timeline"]
        ]
        or ["No supported timestamps"],
    )
    yield (
        "Relationships",
        [
            f"{r['status']} · {r['entity']} · {r['basis']} · "
            + ", ".join(r["artifacts"])
            for r in s["relationships"]
        ]
        or ["No shared identifiers"],
    )
    for domain in sorted({a["domain"] for a in artifacts}):
        yield domain, [line(a) for a in artifacts if a["domain"] == domain]
    yield (
        "Review next steps",
        [
            "Review gaps and verify leads with independent evidence. Preserve the source hashes and custody log separately."
        ],
    )
    yield "Tool versions", [f"{k} {v}" for k, v in s["tools"].items()]
    yield (
        "Chain of custody",
        [
            f"{e['time']} · {e['action']} · {e.get('file', e.get('item', {}).get('id', ''))} · {e['hash']}"
            for e in s["audit"]
        ],
    )


def write(case, s):
    out = case.root / "reports"
    if out.is_symlink():
        raise ValueError("Invalid report directory")
    out.mkdir(exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        p = Path(tmp)
        (p / "report.json").write_text(json.dumps(s, indent=2, ensure_ascii=True))
        pdf = Canvas(str(p / "report.pdf"), pagesize=(612, 792))
        pdf.setTitle("YForensics | Complete Analysis Report")
        page = 0

        def new_page():
            nonlocal page
            page += 1
            pdf.setFillColorRGB(0.06, 0.19, 0.24)
            pdf.setFont("Helvetica-Bold", 12)
            pdf.drawString(40, 753, "YFORENSICS   /   CASE REPORT")
            pdf.drawRightString(572, 753, str(page))
            pdf.line(40, 740, 572, 740)
            return 714

        y = new_page()
        with (p / "report.md").open("w") as md, (p / "report.html").open("w") as web:
            md.write("# Complete Analysis Report\n\n")
            web.write(
                """<!doctype html><meta charset=utf-8><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>YForensics | Case report</title><style>body{max-width:960px;margin:4em auto;color:#182c39;font:15px/1.6 system-ui;padding:1em}h2{border-bottom:2px solid #098376;margin-top:2em}p{overflow-wrap:anywhere;padding:.6em;background:#f1f5f7}</style><h1>Complete Analysis Report</h1>"""
            )
            for heading, lines in sections(s):
                md.write("## " + heading + "\n\n")
                web.write("<h2>" + html.escape(heading) + "</h2>")
                if y < 95:
                    pdf.showPage()
                    y = new_page()
                pdf.setFillColorRGB(0.02, 0.41, 0.39)
                pdf.setFont("Helvetica-Bold", 14)
                pdf.drawString(40, y, heading)
                y -= 22
                for value in lines:
                    text = " ".join(value.split())
                    md.write("    " + text + "\n\n")
                    web.write("<p>" + html.escape(text) + "</p>")
                    for row in textwrap.wrap(text, width=102):
                        if y < 46:
                            pdf.showPage()
                            y = new_page()
                        pdf.setFillColorRGB(0.09, 0.17, 0.22)
                        pdf.setFont("Courier", 8.5)
                        pdf.drawString(
                            40, y, row.encode("cp1252", "replace").decode("cp1252")
                        )
                        y -= 11
                    y -= 6
                y -= 8
        pdf.save()
        for file in p.iterdir():
            os.replace(file, out / file.name)
    return out
