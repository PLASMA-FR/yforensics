"""Atomic job checkpoints and hash-chained custody records."""

import hashlib
import json
import os
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path

from . import __version__
from .model import canonical, digest, utc

SCHEMA = """
CREATE TABLE settings(data TEXT NOT NULL);
CREATE TABLE jobs(id INTEGER PRIMARY KEY, path TEXT UNIQUE, size INTEGER,
 sha256 TEXT, sha512 TEXT, state TEXT, result TEXT);
CREATE TABLE artifacts(id TEXT PRIMARY KEY, file INTEGER, kind TEXT, domain TEXT,
 timestamp TEXT, data TEXT);
CREATE VIRTUAL TABLE words USING fts5(id UNINDEXED, content);
CREATE TABLE audit(seq INTEGER PRIMARY KEY, data TEXT, hash TEXT);
"""


@contextmanager
def regular(path):
    # Walk from / with O_NOFOLLOW on every component, including parent directories.
    parts = Path(path).absolute().parts
    fd = os.open("/", os.O_DIRECTORY)
    try:
        for i, part in enumerate(parts[1:], 1):
            if part == "..":
                raise ValueError("Parent traversal is not allowed")
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if i < len(parts) - 1:
                flags |= os.O_DIRECTORY
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Expected single-link regular file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


def hashes(stream):
    stream.seek(0)
    a, b = hashlib.sha256(), hashlib.sha512()
    size = 0
    while block := stream.read(1024 * 1024):
        a.update(block)
        b.update(block)
        size += len(block)
    stream.seek(0)
    return dict(size=size, sha256=a.hexdigest(), sha512=b.hexdigest())


def paths(source):
    if source.is_symlink():
        raise ValueError("Symlink input refused")
    if not source.is_dir():
        yield source
        return

    def fail(exc):
        raise exc

    for base, dirs, files in os.walk(source, onerror=fail):
        dirs.sort()
        for name in dirs:
            if (Path(base) / name).is_symlink():
                raise ValueError("Symlink directory refused")
        for name in sorted(files):
            yield Path(base) / name


class Case:
    def __init__(self, root, *, new=False):
        self.root = Path(root).absolute()
        if new:
            self.root.mkdir(mode=0o700, parents=True, exist_ok=False)
        path = self.root / "case.sqlite"
        if (
            self.root.is_symlink()
            or path.is_symlink()
            or (not new and not path.is_file())
        ):
            raise ValueError("Use a trusted, existing case directory")
        self.db = sqlite3.connect(path, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        if new:
            self.db.executescript(SCHEMA)
        else:
            self.check()
            self.settings = json.loads(
                self.db.execute("SELECT data FROM settings").fetchone()[0]
            )

    @classmethod
    def create(
        cls, root, source, mode="dfir", examiner="local", profile="full", prefix=""
    ):
        source = Path(os.path.abspath(source))
        if Path(root).resolve().is_relative_to(source.resolve()):
            raise ValueError("Store the case outside the evidence tree")
        if mode not in ("dfir", "ctf") or profile not in ("quick", "full", "deep"):
            raise ValueError("Invalid mode or profile")
        if prefix and (
            mode != "ctf"
            or not prefix.isascii()
            or not prefix.isalnum()
            or len(prefix) > 24
        ):
            raise ValueError("Use an alphanumeric CTF prefix up to 24 characters")
        settings = dict(
            source=str(source),
            created=utc(),
            mode=mode,
            examiner=examiner,
            profile=profile,
            prefix=prefix,
            version=__version__,
            timezone="UTC when unspecified",
        )
        items = []
        for path in paths(source):
            if len(items) >= 1000:
                raise ValueError("More than 1000 inputs. Split the collection.")
            with regular(path) as stream:
                items.append(dict(id=len(items) + 1, path=str(path), **hashes(stream)))
        if not items:
            raise ValueError("No files found")
        case = cls(root, new=True)
        case.settings = settings
        with case.db:
            case.db.execute("INSERT INTO settings VALUES(?)", (canonical(settings),))
            case.log("created", settings=settings)
            for item in items:
                case.db.execute(
                    "INSERT INTO jobs VALUES(:id,:path,:size,:sha256,:sha512,'queued',NULL)",
                    item,
                )
                case.log("ingested", item=item)
        return case

    def log(self, action, **details):
        head = self.db.execute(
            "SELECT hash FROM audit ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        body = dict(
            time=utc(), action=action, previous=head[0] if head else "", **details
        )
        self.db.execute(
            "INSERT INTO audit(data,hash) VALUES(?,?)", (canonical(body), digest(body))
        )

    def audit(self):
        return [
            dict(**json.loads(row["data"]), hash=row["hash"])
            for row in self.db.execute("SELECT * FROM audit ORDER BY seq")
        ]

    def jobs(self):
        return [dict(row) for row in self.db.execute("SELECT * FROM jobs ORDER BY id")]

    def check(self):
        head = ""
        items = []
        saved = {}
        settings = None
        for event in self.audit():
            here = event.pop("hash")
            if event["previous"] != head or digest(event) != here:
                raise ValueError("Audit chain failed")
            head = here
            if event["action"] == "created":
                settings = event["settings"]
            if event["action"] == "ingested":
                items.append(event["item"])
            if event["action"] == "checkpoint":
                saved[event["file"]] = event["digest"]
        if not settings or self.db.execute("SELECT data FROM settings").fetchone()[
            0
        ] != canonical(settings):
            raise ValueError("Case settings changed")
        manifest = []
        for job in self.jobs():
            result = job.pop("result")
            state = job.pop("state")
            if state == "done" and (
                not result or saved.get(job["id"]) != digest(json.loads(result))
            ):
                raise ValueError("Checkpoint changed")
            manifest.append(job)
        if items != manifest:
            raise ValueError("Manifest changed")
        return head

    def close(self):
        self.db.close()
