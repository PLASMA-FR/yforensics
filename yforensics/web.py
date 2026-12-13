"""Loopback-only viewer for one frozen, verified case."""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from .core import verify
from .query import answer
from .reports import write
from .store import Case


class Search(BaseModel):
    expression: str = Field(max_length=512)
    offset: int = Field(default=0, ge=0)
    limit: int = Field(default=100, ge=1, le=250)


def make_app(root, port=8765):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    case = Case(root)
    snap = verify(case)
    reports = write(case, snap)
    case.close()
    static = Path(__file__).with_name("static")
    hosts = {f"localhost:{port}", f"127.0.0.1:{port}"}
    lookup = {a["id"]: a for a in snap["artifacts"]}
    groups = {}
    for a in lookup.values():
        domain = groups.setdefault(a["domain"], {"kinds": {}, "count": 0, "rank": 0})
        domain["count"] += 1
        domain["rank"] = max(domain["rank"], a["rank"])
        domain["kinds"][a["kind"]] = domain["kinds"].get(a["kind"], 0) + 1

    @app.middleware("http")
    async def local(request: Request, call_next):
        host = request.headers.get("host")
        if (
            host not in hosts
            or request.headers.get("origin", "http://" + host) != "http://" + host
            or request.headers.get("sec-fetch-site", "none")
            not in ("same-origin", "none")
        ):
            return PlainTextResponse("Local access only", status_code=403)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'",
            }
        )
        return response

    @app.get("/")
    def home():
        return FileResponse(static / "index.html")

    @app.get("/assets/{name}")
    def asset(name: str):
        if name not in ("app.js", "app.css", "icon.svg"):
            raise HTTPException(404)
        return FileResponse(static / name)

    @app.get("/api/case")
    def summary():
        return {
            **{k: v for k, v in snap.items() if k not in ("artifacts", "timeline")},
            "groups": groups,
            "total": len(lookup),
            "events": len(snap["timeline"]),
        }

    @app.get("/api/artifacts/{aid}")
    def artifact(aid: str):
        if aid not in lookup:
            raise HTTPException(404)
        return lookup[aid]

    @app.post("/api/query")
    def search(body: Search):
        c = Case(root)
        try:
            if c.check() != snap["head"]:
                raise HTTPException(409, "Case changed. Restart the viewer.")
            result = answer(c, snap, body.expression)
            hits = result["citations"]
            return {
                **result,
                "count": len(hits),
                "citations": hits[body.offset : body.offset + body.limit],
            }
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        finally:
            c.close()

    @app.get("/reports/{fmt}")
    def download(fmt: str):
        if fmt not in ("json", "md", "html", "pdf"):
            raise HTTPException(404)
        return FileResponse(reports / f"report.{fmt}", filename=f"report.{fmt}")

    return app
