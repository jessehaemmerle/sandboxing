"""Internal HTTP API of the analyzer container.

Not meant to be reachable by users: it listens only on the internal sandbox
network and is called exclusively by the gateway.

    POST /analyze   body = raw file, X-Filename = percent-encoded name
    GET  /health
"""

from __future__ import annotations

import asyncio
import base64
import os
import tempfile
from pathlib import Path
from urllib.parse import unquote

from fastapi import FastAPI, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from .config import Settings
from .runner import engine_status, run_analysis


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    app = FastAPI(title="mailsandbox-analyzer", docs_url=None, redoc_url=None, openapi_url=None)
    slots = asyncio.Semaphore(settings.workers)

    @app.get("/health")
    def health() -> dict:
        return engine_status(settings)

    @app.post("/analyze")
    async def analyze(request: Request) -> dict:
        filename = unquote(request.headers.get("x-filename", ""))[:255] or "upload"
        fd, tmp_name = tempfile.mkstemp(prefix="in-", dir=settings.work_dir)
        tmp = Path(tmp_name)
        try:
            size = 0
            with os.fdopen(fd, "wb") as handle:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > settings.max_upload_bytes:
                        raise HTTPException(413, "Datei zu groß")
                    handle.write(chunk)
            if size == 0:
                raise HTTPException(400, "Leere Datei")
            async with slots:
                result = await run_in_threadpool(run_analysis, tmp, filename, settings)
        finally:
            tmp.unlink(missing_ok=True)
        return {
            "report": result.report,
            "artifacts": {name: base64.b64encode(blob).decode("ascii")
                          for name, blob in result.artifacts.items()},
        }

    return app


app = create_app()
