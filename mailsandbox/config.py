"""Runtime configuration, read once from environment variables."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass
class Settings:
    # Gateway
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("DATA_DIR", "data")).resolve())
    analyzer_url: str = field(default_factory=lambda: os.environ.get("ANALYZER_URL", "").rstrip("/"))
    max_upload_mb: int = field(default_factory=lambda: _int("MAX_UPLOAD_MB", 50))
    retention_hours: int = field(default_factory=lambda: _int("RETENTION_HOURS", 72))
    workers: int = field(default_factory=lambda: max(1, _int("WORKERS", 2)))
    # There are no accounts. Without a login the only brake on abuse is this
    # cap on analyses that are waiting or running at the same time.
    max_pending: int = field(default_factory=lambda: max(1, _int("MAX_PENDING", 20)))
    # Host names under which the UI may be addressed ("*" = any). Protects a
    # locally running instance against DNS-rebinding attacks from web pages.
    allowed_hosts: list[str] = field(default_factory=lambda: [
        h.strip().lower() for h in os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]").split(",")
        if h.strip()])

    # Analyzer
    work_dir: Path = field(default_factory=lambda: Path(
        os.environ.get("WORK_DIR", os.path.join(tempfile.gettempdir(), "mailsandbox-work"))).resolve())
    job_timeout: int = field(default_factory=lambda: _int("JOB_TIMEOUT_SECONDS", 200))
    clamd_host: str = field(default_factory=lambda: os.environ.get("CLAMD_HOST", ""))
    clamd_port: int = field(default_factory=lambda: _int("CLAMD_PORT", 3310))
    clamd_socket: str = field(default_factory=lambda: os.environ.get("CLAMD_SOCKET", ""))
    yara_extra: str = field(default_factory=lambda: os.environ.get("YARA_EXTRA_RULES", ""))
    # Set by the container setup when the analyzer has no route to any network.
    network_isolated: bool = field(
        default_factory=lambda: os.environ.get("SANDBOX_NETWORK_ISOLATED", "") == "1")

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024
