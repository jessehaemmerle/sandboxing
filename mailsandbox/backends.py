"""How the gateway reaches the analysis engine.

  RemoteBackend    production: HTTP to the analyzer container, which sits on
                   an internal network without internet access.
  EmbeddedBackend  development/single-host: start the isolated job directly.
"""

from __future__ import annotations

import base64
from pathlib import Path
from urllib.parse import quote

from .config import Settings
from .findings import VERDICTS
from .runner import (ARTIFACT_NAME, MAX_ARTIFACT_BYTES, MAX_ARTIFACTS_TOTAL, PNG_MAGIC,
                     AnalysisResult, engine_status, run_analysis)


class BackendError(Exception):
    pass


class EmbeddedBackend:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def analyze(self, path: Path, filename: str) -> AnalysisResult:
        return run_analysis(path, filename, self.settings)

    def health(self) -> dict:
        return engine_status(self.settings)


class RemoteBackend:
    def __init__(self, settings: Settings) -> None:
        import httpx

        self.url = settings.analyzer_url
        # Analysis can legitimately take minutes (LibreOffice rendering).
        self._client = httpx.Client(timeout=httpx.Timeout(settings.job_timeout + 120, connect=10))

    def analyze(self, path: Path, filename: str) -> AnalysisResult:
        import httpx

        try:
            with open(path, "rb") as handle:
                response = self._client.post(
                    f"{self.url}/analyze", content=handle,
                    headers={"X-Filename": quote(filename), "Content-Type": "application/octet-stream"},
                )
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise BackendError(f"Analyse-Dienst nicht erreichbar oder fehlerhaft: {type(exc).__name__}") from exc
        return validate_result(payload)

    def health(self) -> dict:
        import httpx

        try:
            response = self._client.get(f"{self.url}/health", timeout=8)
            response.raise_for_status()
            data = response.json()
            return data if isinstance(data, dict) else {"error": "ungültige Antwort"}
        except (httpx.HTTPError, ValueError) as exc:
            return {"error": f"Analyse-Dienst nicht erreichbar ({type(exc).__name__})"}


def validate_result(payload) -> AnalysisResult:
    """The analyzer handles hostile files; never trust its answer blindly."""
    if not isinstance(payload, dict):
        raise BackendError("Analyse-Dienst lieferte kein Objekt")
    report = payload.get("report")
    if (not isinstance(report, dict) or not isinstance(report.get("root"), dict)
            or not isinstance(report.get("verdict"), dict)
            or report["verdict"].get("level") not in VERDICTS):
        raise BackendError("Analyse-Dienst lieferte einen unvollständigen Bericht")
    artifacts: dict[str, bytes] = {}
    total = 0
    raw_artifacts = payload.get("artifacts") or {}
    if not isinstance(raw_artifacts, dict):
        raise BackendError("Analyse-Dienst lieferte ungültige Vorschaudaten")
    for name, encoded in raw_artifacts.items():
        if not isinstance(name, str) or not ARTIFACT_NAME.match(name) or not isinstance(encoded, str):
            continue
        try:
            blob = base64.b64decode(encoded, validate=True)
        except ValueError:
            continue
        if len(blob) > MAX_ARTIFACT_BYTES or total + len(blob) > MAX_ARTIFACTS_TOTAL:
            continue
        if name.endswith(".png") and not blob.startswith(PNG_MAGIC):
            continue
        total += len(blob)
        artifacts[name] = blob
    return AnalysisResult(report=report, artifacts=artifacts)
