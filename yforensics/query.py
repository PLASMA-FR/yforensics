"""Deterministic search over verified observations."""

import re
import shlex
from datetime import UTC, datetime

import regex

TEMPLATES = {
    "what files were transferred": "domain:Transfers",
    "which addresses appear": "domain:Identities",
    "what dns names appear": "type:DNS",
    "when did events occur": "timeline:true",
    "what is the chronological sequence": "timeline:true",
    "which accounts failed to sign in": 'type:"auth failure"',
    "what flags were found": "domain:Flags",
    "which sites were visited": "domain:Browser",
}


def timepoint(value):
    d = datetime.fromisoformat(value)
    if not d.tzinfo:
        d = d.replace(tzinfo=UTC)
    return d.astimezone(UTC).isoformat(timespec="microseconds")


def query(case, snap, expression):
    if len(expression) > 512:
        raise ValueError("Query too long")
    q = expression.strip()
    if q.endswith("?") or q.lower().startswith(
        ("what ", "which ", "when ", "who ", "how ")
    ):
        question = q.rstrip("?").lower()
        scope = ""
        if m := re.search(r" in (?:the )?(first|second|third) file$", question):
            scope = " file:" + str(["first", "second", "third"].index(m[1]) + 1)
            question = question[: m.start()]
        if question not in TEMPLATES:
            return []
        q = TEMPLATES[question] + scope
    items = snap["artifacts"]
    for token in shlex.split(q):
        field, sep, val = token.partition(":")
        if not sep:
            phrase = '"' + token.replace('"', '""') + '"'
            ids = {
                r[0]
                for r in case.db.execute(
                    "SELECT id FROM words WHERE words MATCH ?", (phrase,)
                )
            }
            items = [a for a in items if a["id"] in ids]
        elif field in ("id", "file", "domain", "status", "type", "exact"):
            key = {"type": "kind", "exact": "value"}.get(field, field)
            items = [a for a in items if str(a[key]).casefold() == val.casefold()]
        elif field == "entity":
            items = [a for a in items if val in a["entities"]]
        elif field in ("after", "before"):
            cut = timepoint(val)
            items = [
                a
                for a in items
                if a["timestamp"] and (a["timestamp"] >= cut) == (field == "after")
            ]
        elif field == "timeline" and val == "true":
            items = sorted(
                [a for a in items if a["timestamp"]], key=lambda a: a["timestamp"]
            )
        elif field == "regex":
            try:
                pattern = regex.compile(val, regex.IGNORECASE)
                items = [a for a in items if pattern.search(a["value"], timeout=0.01)]
            except (regex.error, TimeoutError) as exc:
                raise ValueError("Invalid or expensive pattern") from exc
        else:
            raise ValueError("Unsupported filter")
    return items


def answer(case, snap, q):
    hits = query(case, snap, q)
    return dict(
        result="Matching observations" if hits else "Insufficient evidence",
        citations=hits,
        searched=len(snap["artifacts"]),
        guidance=""
        if hits
        else "Check coverage and the supported question templates or use a field filter.",
    )
