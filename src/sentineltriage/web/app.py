"""Web dashboard: the incident queue an analyst works through.

It is meant to run on the analyst's own machine and listens on 127.0.0.1 only (see cli.py).
There is no login, so three things keep other websites and other machines out:

* TrustedHostMiddleware answers only requests addressed to localhost. This stops "DNS rebinding",
  where a malicious site makes the browser send requests to 127.0.0.1 under its own host name.
* Changes are only accepted as JSON requests with an X-Requested-With header. A form on another
  website cannot add that header without the browser asking this server first (CORS preflight),
  and this server never allows it. That blocks cross-site request forgery.
* A strict Content-Security-Policy: the pages load scripts and styles only from this server.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from ..models import STAGE_NAMES
from ..store import IncidentRow, Store

HERE = Path(__file__).parent
SEVERITY_NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical"}
STATUSES = {"open", "acknowledged", "resolved"}
VERDICTS = {"tp", "fp"}
PAGE_SIZE = 50


class Update(BaseModel):
    status: str | None = None
    verdict: str | None = None
    note: str | None = Field(default=None, max_length=5000)


def _utc(ts: datetime | None) -> str:
    if ts is None:
        return "-"
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _duration(start: datetime, end: datetime) -> str:
    seconds = int((end - start).total_seconds())
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60} min"
    return f"{seconds // 3600} h {seconds % 3600 // 60} min"


def incident_json(row: IncidentRow, with_groups: bool = False) -> dict:
    data = {
        "id": row.id, "rank": row.rank, "title": row.title, "score": row.score, "priority": row.priority,
        "start": row.start.isoformat(), "end": row.end.isoformat(), "alert_count": row.alert_count,
        "sources": row.sources, "stages": [STAGE_NAMES[s] for s in row.stages],
        "entities": [{"kind": k, "value": v} for k, v in row.entities],
        "factors": row.factors, "rule_keys": row.rule_keys,
        "status": row.status, "verdict": row.verdict, "note": row.note,
    }
    if with_groups:
        data["groups"] = [{
            "source": g.source, "rule_id": g.rule_id, "name": g.name, "category": g.category,
            "severity": SEVERITY_NAMES.get(g.severity), "start": g.start.isoformat(), "end": g.end.isoformat(),
            "count": g.count, "compromise": g.compromise,
            "entities": [{"kind": k, "value": v, "role": r} for k, v, r in g.entities], "sample": g.sample,
        } for g in row.groups]
    return data


def create_app(db_path: str | Path, extra_hosts: list[str] | None = None) -> FastAPI:
    store = Store(db_path)
    # The interactive API docs load scripts from a CDN, which the CSP below forbids, so they are off.
    app = FastAPI(title="SentinelTriage", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["localhost", "127.0.0.1", "[::1]", *(extra_hosts or [])],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["utc"] = _utc
    templates.env.globals.update(STAGE_NAMES=STAGE_NAMES, SEVERITY_NAMES=SEVERITY_NAMES, duration=_duration)

    def current_run(run_id: int | None):
        run = store.run(run_id) if run_id else store.latest_run()
        if run is None and run_id:
            raise HTTPException(404, "Run not found")
        return run

    # --- pages ---------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def incidents_page(request: Request, run: int | None = None, priority: str | None = None,
                       status: str | None = None, q: str | None = None, page: int = 1):
        current = current_run(run)
        rows, total = ([], 0)
        if current:
            rows, total = store.incidents(current.id, priority or None, status or None, q or None,
                                          limit=PAGE_SIZE, offset=(max(page, 1) - 1) * PAGE_SIZE)
        return templates.TemplateResponse(request, "incidents.html", {
            "run": current, "rows": rows, "total": total, "page": max(page, 1),
            "pages": max(1, -(-total // PAGE_SIZE)), "filters": {"priority": priority or "", "status": status or "",
                                                                  "q": q or ""},
        })

    @app.get("/incidents/{incident_id}", response_class=HTMLResponse)
    def incident_page(request: Request, incident_id: int):
        row = store.incident(incident_id)
        if row is None:
            raise HTTPException(404, "Incident not found")
        return templates.TemplateResponse(request, "incident.html", {"row": row, "run": store.run(row.run_id)})

    @app.get("/evaluation", response_class=HTMLResponse)
    def evaluation_page(request: Request, run: int | None = None):
        return templates.TemplateResponse(request, "evaluation.html", {"run": current_run(run)})

    @app.get("/runs", response_class=HTMLResponse)
    def runs_page(request: Request):
        return templates.TemplateResponse(request, "runs.html", {"runs": store.runs(), "run": store.latest_run()})

    # --- JSON API ----------------------------------------------------------------
    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/runs")
    def api_runs():
        return [{"id": r.id, "created_at": r.created_at.isoformat(), "label": r.label, "alerts_in": r.alerts_in,
                 "alerts_kept": r.alerts_kept, "incidents": r.incident_count, "by_priority": r.by_priority,
                 "suppressed": r.suppressed, "evaluation": r.evaluation} for r in store.runs()]

    @app.get("/api/incidents")
    def api_incidents(run: int | None = None, priority: str | None = None, status: str | None = None,
                      q: str | None = None, limit: int = 100, offset: int = 0):
        current = current_run(run)
        if current is None:
            return {"run": None, "total": 0, "incidents": []}
        rows, total = store.incidents(current.id, priority, status, q, limit=min(max(limit, 1), 1000),
                                      offset=max(offset, 0))
        return {"run": current.id, "total": total, "incidents": [incident_json(r) for r in rows]}

    @app.get("/api/incidents/{incident_id}")
    def api_incident(incident_id: int):
        row = store.incident(incident_id)
        if row is None:
            raise HTTPException(404, "Incident not found")
        return incident_json(row, with_groups=True)

    @app.post("/api/incidents/{incident_id}")
    def api_update(incident_id: int, update: Update, request: Request):
        if request.headers.get("x-requested-with") != "fetch":
            raise HTTPException(403, "Missing X-Requested-With header")
        if update.status and update.status not in STATUSES:
            raise HTTPException(422, f"status must be one of {sorted(STATUSES)}")
        if update.verdict and update.verdict not in VERDICTS:
            raise HTTPException(422, "verdict must be 'tp' or 'fp'")
        row = store.set_status(incident_id, update.status, update.verdict, update.note)
        if row is None:
            raise HTTPException(404, "Incident not found")
        return JSONResponse(incident_json(store.incident(incident_id)))

    return app
