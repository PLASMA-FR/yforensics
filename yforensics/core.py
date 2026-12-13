"""Verification and transactional indexing shared by the UI and CLI."""

import json
import sqlite3
import subprocess
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from importlib.metadata import version
from pathlib import Path

from .model import Result, canonical, digest, utc
from .store import hashes, regular

PACKAGES = [
    "yforensics",
    "dpkt",
    "pillow",
    "pypdf",
    "defusedxml",
    "mutagen",
    "pyelftools",
    "pefile",
    "python-magic",
    "libarchive-c",
    "dissect.fat",
    "dissect.extfs",
    "dissect.ntfs",
    "dissect.volume",
]


def versions():
    return {
        "python": sys.version.split()[0],
        "sqlite": sqlite3.sqlite_version,
        **{p: version(p) for p in PACKAGES},
    }


def parse(job, settings):
    args = [
        sys.executable,
        "-I",
        "-B",
        "-m",
        "yforensics.worker",
        settings["mode"],
        settings["profile"],
        settings["prefix"],
        Path(job["path"]).name,
    ]
    with tempfile.TemporaryDirectory() as tmp, regular(job["path"]) as f:

        def validate():
            if any(job[k] != v for k, v in hashes(f).items()):
                raise ValueError(f"Evidence {job['id']} hash mismatch")

        validate()
        run = subprocess.run(
            args,
            stdin=f,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            cwd=tmp,
            env={"LANG": "C.UTF-8", "TZ": "UTC"},
        )
        validate()
        if run.returncode:
            raise ValueError(
                f"worker stopped ({run.returncode}), check sandbox, dependencies or resource limits"
            )
        return Result.model_validate_json(run.stdout).model_dump(mode="json")


def replay(job, settings):
    try:
        first = (
            json.loads(job["result"])
            if job["state"] == "done"
            else parse(job, settings)
        )
        second = parse(job, settings)
        if first != second:
            raise ValueError("Extraction did not reproduce")
        return second, None
    except subprocess.TimeoutExpired:
        return None, "worker wall clock limit"
    except (OSError, ValueError) as exc:
        return None, str(exc)[:250]


def rows(job, result):
    for i, a in enumerate(result["artifacts"]):
        yield dict(
            a,
            file=job["id"],
            id=digest([job["id"], job["sha256"], i, a])[:20],
            verified=True,
        )


def index(case, job, result):
    db = case.db
    fid = job["id"]
    db.execute(
        "DELETE FROM words WHERE id IN (SELECT id FROM artifacts WHERE file=?)", (fid,)
    )
    db.execute("DELETE FROM artifacts WHERE file=?", (fid,))
    for a in rows(job, result):
        db.execute(
            "INSERT INTO artifacts VALUES(?,?,?,?,?,?)",
            (a["id"], fid, a["kind"], a["domain"], a["timestamp"], canonical(a)),
        )
        content = " ".join(
            [
                a["kind"],
                a["domain"],
                a["value"],
                a["location"],
                *a["path"],
                *a["entities"],
            ]
        )
        db.execute("INSERT INTO words VALUES(?,?)", (a["id"], content))


def analyze(case, progress=None):
    case.check()
    jobs = case.jobs()
    with case.db:
        case.log(
            "analysis",
            tools=versions(),
            worker=["python", "-I", "-B", "-m", "yforensics.worker"],
            timeout=20,
        )
        case.db.execute("UPDATE jobs SET state='running' WHERE state!='done'")
    with ThreadPoolExecutor(max_workers=2) as pool:
        for i, (job, (result, error)) in enumerate(
            zip(jobs, pool.map(lambda j: replay(j, case.settings), jobs), strict=True),
            1,
        ):
            fid = job["id"]
            with case.db:
                if error:
                    case.log("failure", file=fid, reason=error)
                    case.db.execute(
                        "UPDATE jobs SET state='failed', result=? WHERE id=?",
                        (
                            canonical(
                                {"gaps": [error], "engines": [], "artifacts": []}
                            ),
                            fid,
                        ),
                    )
                    index(case, job, {"artifacts": []})
                else:
                    index(case, job, result)
                    case.db.execute(
                        "UPDATE jobs SET state='done',result=? WHERE id=?",
                        (canonical(result), fid),
                    )
                    case.log(
                        "checkpoint",
                        file=fid,
                        digest=digest(result),
                        artifacts=len(result["artifacts"]),
                        engines=result["engines"],
                        gaps=result["gaps"],
                    )
            if progress:
                progress(i, len(jobs))
    return snapshot(case)


def verify(case):
    case.check()
    for job in case.jobs():
        if job["state"] != "done":
            raise ValueError(f"File {job['id']} incomplete. Resume the case.")
        result, error = replay(job, case.settings)
        if error:
            raise ValueError(error)
        actual = [
            json.loads(r[0])
            for r in case.db.execute(
                "SELECT data FROM artifacts WHERE file=? ORDER BY rowid", (job["id"],)
            )
        ]
        if actual != list(rows(job, result)):
            raise ValueError("Artifact index changed")
    with case.db:
        case.log("verified", tools=versions())
    return snapshot(case)


def correlate(items):
    groups = defaultdict(list)
    failures = defaultdict(list)
    for a in items:
        for entity in set(a["entities"]):
            groups[entity].append(a["id"])
        if a["kind"] == "auth failure" and a["timestamp"]:
            failures[tuple(a["entities"])].append(a)
    links = [
        dict(
            entity=k,
            artifacts=groups[k],
            status="WEAK_CORRELATION",
            basis="exact shared identifier",
        )
        for k in sorted(groups)
        if len(groups[k]) > 1
    ]
    leads = []
    for events in failures.values():
        events.sort(key=lambda a: a["timestamp"])
        for i in range(2, len(events)):
            sample = events[i - 2 : i + 1]
            span = datetime.fromisoformat(
                sample[-1]["timestamp"]
            ) - datetime.fromisoformat(sample[0]["timestamp"])
            if (
                span.total_seconds() <= 300
                and len({a["timestamp"] for a in sample}) == 3
            ):
                leads.append(
                    dict(
                        rule="AUTH-001 v1",
                        technique="T1110.001",
                        tactic="Credential Access",
                        classification="Possible repeated password guessing",
                        status="INFERRED",
                        mapping="Suspected",
                        basis="Three distinct failure times for the same account and source within five minutes",
                        alternative="Mistyped or stale credentials",
                        missing="Independent authentication context",
                        artifacts=[a["id"] for a in sample],
                    )
                )
                break
    return links, leads


def snapshot(case):
    head = case.check()
    files = []
    artifacts = []
    seen = {}
    for job in case.jobs():
        result = json.loads(job.pop("result") or "{}")
        job["duplicate_of"] = seen.get(job["sha256"])
        seen.setdefault(job["sha256"], job["id"])
        files.append(
            dict(
                job,
                engines=result.get("engines", []),
                gaps=result.get("gaps", ["pending"]),
            )
        )
        if job["state"] == "done":
            artifacts.extend(rows(job, result))
    links, leads = correlate(artifacts)
    timeline = sorted(
        [a for a in artifacts if a["timestamp"]], key=lambda a: a["timestamp"]
    )
    artifacts.sort(key=lambda a: -a["rank"])
    return dict(
        case=case.settings,
        head=head,
        files=files,
        artifacts=artifacts,
        timeline=[a["id"] for a in timeline],
        relationships=links,
        leads=leads,
        audit=case.audit(),
        tools=versions(),
        generated=utc(),
    )
