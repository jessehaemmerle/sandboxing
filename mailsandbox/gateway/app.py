"""The user-facing web application.

The gateway never parses an uploaded file. It stores the bytes in quarantine,
hands them to the analyzer, keeps the resulting report and the harmless
previews, and deletes the original.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import re
import secrets
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import unquote

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from ..backends import EmbeddedBackend, RemoteBackend
from ..config import Settings
from ..runner import ARTIFACT_NAME
from .store import Store

log = logging.getLogger("mailsandbox.gateway")

STATIC_DIR = Path(__file__).parent / "static"
ANALYSIS_ID = re.compile(r"\A[0-9a-f]{32}\Z")

APP_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; frame-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)
# For everything derived from an upload: an opaque origin without script,
# network access, forms or plugins – regardless of what the content says.
ARTIFACT_CSP = (
    "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
)


def clean_filename(raw: str) -> str:
    name = unquote(raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if unicodedata.category(ch) != "Cc")
    return name.strip()[:255] or "upload"


def host_name(header: str) -> str:
    """Host header without the port: "localhost:8080" -> "localhost", "[::1]:80" -> "[::1]"."""
    host = header.strip().lower()
    if host.startswith("["):
        return host[: host.find("]") + 1]
    return host.split(":", 1)[0]


def create_app(settings: Settings | None = None, backend=None) -> FastAPI:
    settings = settings or Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(settings.data_dir)
    if backend is None:
        backend = RemoteBackend(settings) if settings.analyzer_url else EmbeddedBackend(settings)
    pool = ThreadPoolExecutor(max_workers=settings.workers, thread_name_prefix="analysis")
    health_cache: dict = {"at": 0.0, "value": None}

    def process(analysis_id: str, filename: str) -> None:
        path = store.quarantine_path(analysis_id)
        try:
            store.set_running(analysis_id)
            result = backend.analyze(path, filename)
            store.complete(analysis_id, result.report, result.artifacts)
        except Exception as exc:
            log.exception("analysis %s failed", analysis_id)
            store.fail(analysis_id, str(exc) or type(exc).__name__)
        finally:
            path.unlink(missing_ok=True)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        store.purge_older_than(settings.retention_hours)
        # Pick up work that was interrupted by a restart.
        for record in store.unfinished():
            if store.quarantine_path(record["id"]).is_file():
                pool.submit(process, record["id"], record["filename"])
            else:
                store.fail(record["id"], "Analyse wurde durch einen Neustart unterbrochen")
        yield
        pool.shutdown(wait=False, cancel_futures=True)
        store.close()

    app = FastAPI(title="Mail-Sandbox", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.store = store
    app.state.settings = settings

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # DNS rebinding: a hostile web page can point its own domain at
        # 127.0.0.1 and would then be "same origin" with this app. Requests
        # that do not name us by an expected host are refused.
        if "*" not in settings.allowed_hosts and host_name(request.headers.get("host", "")) not in settings.allowed_hosts:
            return Response("Unbekannter Host", status_code=421)
        if settings.auth_password:
            supplied = ""
            header = request.headers.get("authorization", "")
            if header.lower().startswith("basic "):
                try:
                    supplied = base64.b64decode(header[6:], validate=True).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    supplied = ""
            expected = f"{settings.auth_user}:{settings.auth_password}"
            if not secrets.compare_digest(supplied.encode(), expected.encode()):
                return Response("Anmeldung erforderlich", status_code=401,
                                headers={"WWW-Authenticate": 'Basic realm="Mail-Sandbox", charset="UTF-8"'})
        # Cross-site request forgery: state-changing calls must come from our
        # own script (custom header) and, where the browser says so, our origin.
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            if (request.headers.get("x-requested-with") != "mailsandbox"
                    or request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none")):
                return JSONResponse({"detail": "Anfrage abgelehnt"}, status_code=403)

        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", APP_CSP)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def load(analysis_id: str) -> dict:
        if not ANALYSIS_ID.match(analysis_id):
            raise HTTPException(404, "Analyse nicht gefunden")
        record = store.get(analysis_id)
        if record is None:
            raise HTTPException(404, "Analyse nicht gefunden")
        return record

    @app.get("/api/health")
    def health() -> dict:
        if time.monotonic() - health_cache["at"] > 15 or health_cache["value"] is None:
            health_cache["value"] = backend.health()
            health_cache["at"] = time.monotonic()
        return {
            "engines": health_cache["value"],
            "max_upload_mb": settings.max_upload_mb,
            "retention_hours": settings.retention_hours,
        }

    @app.get("/api/analyses")
    def list_analyses() -> list[dict]:
        store.purge_older_than(settings.retention_hours)
        return store.list()

    @app.post("/api/analyses", status_code=201)
    async def upload(request: Request) -> dict:
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > settings.max_upload_bytes:
            raise HTTPException(413, f"Datei ist größer als {settings.max_upload_mb} MB")
        analysis_id = secrets.token_hex(16)
        filename = clean_filename(request.headers.get("x-filename", ""))
        path = store.quarantine_path(analysis_id)
        digest = hashlib.sha256()
        size = 0
        try:
            with open(path, "xb") as handle:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > settings.max_upload_bytes:
                        raise HTTPException(413, f"Datei ist größer als {settings.max_upload_mb} MB")
                    digest.update(chunk)
                    handle.write(chunk)
            if size == 0:
                raise HTTPException(400, "Die Datei ist leer")
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        path.chmod(0o600)
        store.create(analysis_id, filename, size, digest.hexdigest())
        pool.submit(process, analysis_id, filename)
        return {"id": analysis_id}

    @app.get("/api/analyses/{analysis_id}")
    def get_analysis(analysis_id: str) -> dict:
        return load(analysis_id)

    @app.delete("/api/analyses/{analysis_id}", status_code=204)
    def delete_analysis(analysis_id: str) -> Response:
        load(analysis_id)
        store.delete(analysis_id)
        return Response(status_code=204)

    @app.get("/api/analyses/{analysis_id}/artifacts/{name}")
    def artifact(analysis_id: str, name: str) -> FileResponse:
        load(analysis_id)
        if not ARTIFACT_NAME.match(name):
            raise HTTPException(404, "Nicht gefunden")
        path = store.artifact_path(analysis_id, name)
        if not path.is_file():
            raise HTTPException(404, "Nicht gefunden")
        media = "image/png" if name.endswith(".png") else "text/html; charset=utf-8"
        return FileResponse(path, media_type=media, headers={
            "Content-Security-Policy": ARTIFACT_CSP,
            "Content-Disposition": "inline",
            "Cache-Control": "private, no-store",
        })

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


def app_factory() -> FastAPI:
    """Entry point for `uvicorn mailsandbox.gateway.app:app_factory --factory`."""
    return create_app()
