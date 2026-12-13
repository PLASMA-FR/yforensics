import json
import sqlite3
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path

import typer
from rich.console import Console
from rich.progress import Progress

from .core import analyze as run
from .core import verify as replay
from .core import versions
from .query import answer
from .reports import line, write
from .store import Case

app = typer.Typer(
    no_args_is_help=True, help="Offline forensic review. Start with analyze PATH."
)
console = Console(markup=False, highlight=False)


def command(fn):
    @wraps(fn)
    def checked(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except (ValueError, OSError, sqlite3.Error) as exc:
            console.print(f"Error: {exc}", style="red")
            raise typer.Exit(1) from exc

    return app.command()(checked)


def finish(c):
    console.print(f"Case {c.root}")
    with Progress(disable=not console.is_terminal) as p:
        task = p.add_task("Analyzing and verifying", total=len(c.jobs()))
        s = run(c, lambda i, n: p.update(task, completed=i))
    output = write(c, s)
    console.print("Key findings", style="bold cyan")
    for a in s["artifacts"][:12]:
        console.print(line(a))
    console.print(
        f"{sum(len(j['gaps']) for j in s['files'])} coverage notes · Reports in {output}"
    )
    console.print(f"Audit head {s['head']}")
    if any(j["state"] != "done" for j in s["files"]):
        console.print("Some jobs failed. See coverage and use resume.")
        raise typer.Exit(2)


@command
def analyze(
    path: Path,
    case: Path | None = None,
    mode: str = "dfir",
    profile: str = "full",
    examiner: str = "local",
    prefix: str = "",
):
    """Create a new case and generate verified reports. Profiles are quick, full and deep."""
    root = case or Path(".yforensics") / datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%f")
    finish(Case.create(root, path, mode, examiner, profile, prefix))


@command
def resume(case: Path):
    """Resume queued jobs and replay previous checkpoints."""
    finish(Case(case))


@command
def verify(case: Path):
    """Check the custody chain, evidence, extraction and indexed records."""
    s = replay(Case(case))
    console.print(
        f"Verified {len(s['artifacts'])} observations. Audit head {s['head']}"
    )


@command
def report(case: Path):
    """Re-verify and regenerate the four report files."""
    c = Case(case)
    console.print(write(c, replay(c)))


@command
def ask(case: Path, question: str):
    """Use a supported question template or structured search."""
    c = Case(case)
    result = answer(c, replay(c), question)
    console.print(result["result"], result["guidance"])
    for a in result["citations"]:
        console.print(line(a))


@command
def search(case: Path, expression: str):
    """Search verified metadata with FTS and field filters."""
    ask(case, expression)


@command
def timeline(case: Path):
    for a in answer_view(case, "timeline:true"):
        console.print(a["timestamp"], line(a))


def answer_view(case, q):
    c = Case(case)
    return answer(c, replay(c), q)["citations"]


@command
def flags(case: Path):
    ask(case, "domain:Flags")


@command
def evidence(case: Path):
    console.print_json(json.dumps(replay(Case(case))["files"]))


@command
def attack_chain(case: Path):
    console.print_json(json.dumps(replay(Case(case))["leads"]))


@command
def tools():
    """Show parser versions."""
    console.print_json(json.dumps(versions()))


@command
def serve(case: Path, port: int = 8765):
    """Serve a verified snapshot on loopback."""
    import uvicorn

    from .web import make_app

    uvicorn.run(make_app(case, port), host="127.0.0.1", port=port, access_log=False)
