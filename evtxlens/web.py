"""Local web host. Binds to loopback, serves the UI and the JSON API."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import re
import sqlite3
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__, ai, analysis, config, db, parser, query

logger = logging.getLogger("evtxlens.web")


@asynccontextmanager
async def lifespan(app: FastAPI):
    config.ensure_dirs()
    db.connect().close()
    yield


app = FastAPI(title="EVTX Lens", version=__version__, docs_url=None, redoc_url=None,
              openapi_url=None, lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def get_conn():
    conn = db.connect()
    try:
        yield conn
    finally:
        conn.close()


# FastAPI dependency without the extra import noise
from fastapi import Depends  # noqa: E402

Conn = Depends(get_conn)

# --------------------------------------------------------------------- jobs
# Ingestion of a large Security.evtx can take minutes. Run it in a worker
# thread, report live counters, and never block the HTTP response.
_JOBS: dict[str, dict] = {}
_JOBS_LOCK = threading.Lock()
_JOB_KEEP = 50


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _job_update(job_id: str, **fields) -> None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        if job is not None:
            job.update(fields)


def _job_snapshot(job_id: str) -> dict | None:
    with _JOBS_LOCK:
        job = _JOBS.get(job_id)
        return dict(job) if job else None


def _run_ingest_job(job_id: str, path: Path, force: bool, display_path: str | None) -> None:
    conn = db.connect()
    try:
        _job_update(job_id, state="running", phase="parsing")

        def progress(records: int, inserted: int) -> None:
            _job_update(job_id, records=records, inserted=inserted)

        result = parser.ingest_file(
            conn, path, force=force, display_path=display_path, progress=progress
        )
        _job_update(job_id, state="done", phase="done", result=result,
                    records=result.get("records", 0),
                    inserted=result.get("inserted", 0), finished_at=_now())
    except Exception as exc:  # noqa: BLE001 - surface the message to the UI
        _job_update(job_id, state="error", phase="error", error=str(exc),
                    finished_at=_now())
        if display_path and display_path.startswith("inbox/"):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
    finally:
        conn.close()


def _start_job(path: Path, force: bool, display_path: str | None) -> dict:
    job_id = uuid.uuid4().hex[:16]
    job = {
        "job_id": job_id,
        "state": "queued",
        "phase": "queued",
        "file": path.name,
        "path": display_path or str(path),
        "records": 0,
        "inserted": 0,
        "error": None,
        "result": None,
        "started_at": _now(),
        "finished_at": None,
    }
    with _JOBS_LOCK:
        _JOBS[job_id] = job
        if len(_JOBS) > _JOB_KEEP:
            for old in sorted(_JOBS, key=lambda k: _JOBS[k]["started_at"])[: len(_JOBS) - _JOB_KEEP]:
                _JOBS.pop(old, None)
    threading.Thread(
        target=_run_ingest_job,
        args=(job_id, path, force, display_path),
        daemon=True,
        name=f"ingest-{job_id}",
    ).start()
    return job


def _ingest_now(conn: sqlite3.Connection, path: Path, force: bool,
                display_path: str | None) -> dict:
    return parser.ingest_file(conn, path, force=force, display_path=display_path)


class IngestPath(BaseModel):
    path: str
    force: bool = False


class AskRequest(BaseModel):
    question: str = ""
    event_id: int | None = None


class QueryRequest(BaseModel):
    text: str


def _safe_filename(name: str) -> str:
    name = Path(name or "upload.evtx").name
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "upload.evtx"
    if not name.lower().endswith(".evtx"):
        name += ".evtx"
    return name[:120]


@app.get("/")
def index():
    return FileResponse(config.WEBUI_DIR / "index.html", media_type="text/html")


app.mount("/static", StaticFiles(directory=str(config.WEBUI_DIR)), name="static")


@app.get("/api/health")
def health(conn: sqlite3.Connection = Conn):
    return {
        "status": "ok",
        "version": __version__,
        "offline": True,
        "events": analysis.event_count(conn),
        "ai": ai.status(),
    }


@app.get("/api/stats")
def stats(conn: sqlite3.Connection = Conn):
    return analysis.stats(conn)


@app.get("/api/files")
def list_files(conn: sqlite3.Connection = Conn):
    return {"files": analysis.files(conn)}


@app.post("/api/ingest/path")
def ingest_path(body: IngestPath, conn: sqlite3.Connection = Conn,
                wait: bool = Query(False)):
    path = Path(body.path).expanduser()
    if not config.is_allowed_path(path):
        raise HTTPException(
            403,
            "path is outside the allowed roots; copy the file into data/inbox or use upload",
        )
    if not path.is_file():
        raise HTTPException(404, "file not found")
    if not parser.evtx_magic_ok(path):
        raise HTTPException(400, "not an EVTX file (missing ElfFile header)")
    if wait:
        return _ingest_now(conn, path, body.force, None)
    return _start_job(path, body.force, None)


@app.post("/api/ingest/upload")
async def ingest_upload(request: Request, filename: str = Query("upload.evtx"),
                        force: bool = Query(False), wait: bool = Query(False),
                        conn: sqlite3.Connection = Conn):
    config.ensure_dirs()
    target = config.INBOX_DIR / _safe_filename(filename)
    digest = hashlib.sha256()
    size = 0
    tmp = target.with_suffix(target.suffix + ".part")
    try:
        with open(tmp, "wb") as fh:
            async for chunk in request.stream():
                if not chunk:
                    continue
                size += len(chunk)
                if size > config.MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "upload too large")
                digest.update(chunk)
                fh.write(chunk)
        if size == 0:
            raise HTTPException(400, "empty upload")
        with open(tmp, "rb") as fh:
            header = fh.read(8)
        if header != config.EVTX_MAGIC:
            raise HTTPException(400, "not an EVTX file (missing ElfFile header)")
        final = config.INBOX_DIR / f"{digest.hexdigest()[:16]}_{target.name}"
        tmp.replace(final)
        display = f"inbox/{final.name}"
        if wait:
            result = _ingest_now(conn, final, force, display)
            result["uploaded_name"] = target.name
            return result
        job = _start_job(final, force, display)
        job["uploaded_name"] = target.name
        job["size"] = size
        return job
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


@app.get("/api/ingest/job/{job_id}")
def ingest_job(job_id: str):
    job = _job_snapshot(job_id)
    if job is None:
        raise HTTPException(404, "unknown ingest job")
    return job


@app.get("/api/ingest/jobs")
def ingest_jobs():
    with _JOBS_LOCK:
        jobs = sorted(_JOBS.values(), key=lambda j: j["started_at"], reverse=True)
        return {"jobs": [dict(j) for j in jobs[:20]]}


@app.get("/api/events")
def search_events(conn: sqlite3.Connection = Conn, q: str = "", limit: int = 100,
                  offset: int = 0, sort: str = "ts_desc"):
    try:
        return analysis.search(conn, q, limit=limit, offset=offset, sort=sort)
    except ValueError as exc:
        raise HTTPException(400, f"invalid query: {exc}")


@app.get("/api/event/{uid}")
def event_detail(uid: str, conn: sqlite3.Connection = Conn):
    detail = analysis.event_detail(conn, uid)
    if not detail:
        raise HTTPException(404, "event not found")
    return detail


@app.get("/api/eventid/{event_id}/summary")
def eventid_summary(event_id: int, conn: sqlite3.Connection = Conn, q: str = ""):
    try:
        return analysis.eventid_summary(conn, event_id, q)
    except ValueError as exc:
        raise HTTPException(400, f"invalid filter: {exc}")


@app.get("/api/eventid/{event_id}/related")
def eventid_related(event_id: int, conn: sqlite3.Connection = Conn,
                    window: int = 15, limit: int = 25):
    return analysis.eventid_related(conn, event_id, window_minutes=window, limit=limit)


@app.get("/api/pivot")
def pivot(conn: sqlite3.Connection = Conn, field: str = "user", value: str = "",
          limit: int = 100):
    try:
        return analysis.pivot(conn, field, value, limit=limit)
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/timeline")
def timeline(conn: sqlite3.Connection = Conn, q: str = "", bucket: str = "hour"):
    try:
        return analysis.timeline(conn, q, bucket)
    except ValueError as exc:
        raise HTTPException(400, f"invalid query: {exc}")


@app.get("/api/rules")
def rules(conn: sqlite3.Connection = Conn, window: int = 10):
    return analysis.rules(conn, window_minutes=window)


@app.get("/api/export")
def export(conn: sqlite3.Connection = Conn, q: str = "", format: str = "json",
           limit: int = 10000):
    try:
        rows = analysis.export_rows(conn, q, limit=limit)
    except ValueError as exc:
        raise HTTPException(400, f"invalid query: {exc}")
    payload = analysis.envelope({"events": rows}, conn, q)
    stem = f"evtxlens-export-{payload['result_sha256'][:12]}"
    if format == "csv":
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()) if rows else ["uid"])
        writer.writeheader()
        writer.writerows(rows)
        return Response(
            buffer.getvalue(), media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{stem}.csv"'},
        )
    if format == "ndjson":
        body = "\n".join(json.dumps(r, sort_keys=True) for r in rows)
        return Response(
            body, media_type="application/x-ndjson",
            headers={"Content-Disposition": f'attachment; filename="{stem}.ndjson"'},
        )
    return JSONResponse(
        payload, headers={"Content-Disposition": f'attachment; filename="{stem}.json"'}
    )


@app.get("/api/ai/status")
def ai_status():
    return ai.status()


@app.post("/api/ai/analyze")
def ai_analyze(body: AskRequest, conn: sqlite3.Connection = Conn):
    if body.event_id is not None:
        exists = conn.execute(
            "SELECT 1 FROM events WHERE event_id = ? LIMIT 1", (body.event_id,)
        ).fetchone()
        if not exists:
            raise HTTPException(404, f"event id {body.event_id} is not present in the index")
    try:
        return ai.analyze(conn, body.question, body.event_id)
    except Exception as exc:  # noqa: BLE001 - AI is advisory, never a 500
        logger.exception("AI analyze failed")
        return {"available": False, "reason": f"analysis failed: {type(exc).__name__}: {exc}"}


@app.post("/api/ai/query")
def ai_query(body: QueryRequest, conn: sqlite3.Connection = Conn):
    try:
        return ai.nl_to_query(conn, body.text)
    except Exception as exc:  # noqa: BLE001 - AI is advisory, never a 500
        logger.exception("AI query translation failed")
        return {"available": False, "reason": f"translation failed: {type(exc).__name__}: {exc}"}
