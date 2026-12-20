"""Persistence for the gateway: SQLite for records, plain files for artifacts.

Uploaded originals live in <data>/quarantine only until their analysis has
finished; afterwards only the report and the harmless previews are kept.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
import time
from pathlib import Path

_SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL,            -- queued | running | done | error
    verdict TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    finished_at REAL,
    error TEXT NOT NULL DEFAULT '',
    report TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS analyses_created ON analyses (created_at DESC);
"""

_SUMMARY_COLUMNS = "id, filename, size, sha256, status, verdict, created_at, finished_at, error"


class Store:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.quarantine = data_dir / "quarantine"
        self.artifacts = data_dir / "artifacts"
        for directory in (self.quarantine, self.artifacts):
            directory.mkdir(parents=True, exist_ok=True)
            os.chmod(directory, 0o700)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(data_dir / "mailsandbox.sqlite3", check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock, self._db:
            self._db.executescript(_SCHEMA)

    def _execute(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        with self._lock, self._db:
            return self._db.execute(sql, params).fetchall()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # -- records -----------------------------------------------------------

    def create(self, analysis_id: str, filename: str, size: int, sha256: str) -> None:
        self._execute(
            "INSERT INTO analyses (id, filename, size, sha256, status, created_at) VALUES (?,?,?,?,?,?)",
            (analysis_id, filename, size, sha256, "queued", time.time()),
        )

    def set_running(self, analysis_id: str) -> None:
        self._execute("UPDATE analyses SET status='running' WHERE id=?", (analysis_id,))

    def complete(self, analysis_id: str, report: dict, artifacts: dict[str, bytes]) -> bool:
        """Store the result. Returns False (and stores nothing) if the record
        was deleted while its analysis was still running."""
        target = self.artifacts / analysis_id
        with self._lock, self._db:
            if not self._db.execute("SELECT 1 FROM analyses WHERE id=?", (analysis_id,)).fetchone():
                return False
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir(mode=0o700)
            for name, blob in artifacts.items():
                (target / name).write_bytes(blob)
            self._db.execute(
                "UPDATE analyses SET status='done', verdict=?, finished_at=?, report=? WHERE id=?",
                (report.get("verdict", {}).get("level", ""), time.time(),
                 json.dumps(report, ensure_ascii=False), analysis_id),
            )
        return True

    def fail(self, analysis_id: str, error: str) -> None:
        self._execute(
            "UPDATE analyses SET status='error', finished_at=?, error=? WHERE id=?",
            (time.time(), error[:500], analysis_id),
        )

    def get(self, analysis_id: str) -> dict | None:
        rows = self._execute("SELECT * FROM analyses WHERE id=?", (analysis_id,))
        if not rows:
            return None
        record = dict(rows[0])
        raw = record.pop("report")
        record["report"] = json.loads(raw) if raw else None
        return record

    def summaries(self, analysis_ids: list[str]) -> list[dict]:
        """Status lines for exactly the given ids – there is no way to list
        analyses one does not already know the id of."""
        if not analysis_ids:
            return []
        marks = ",".join("?" * len(analysis_ids))
        rows = self._execute(
            f"SELECT {_SUMMARY_COLUMNS} FROM analyses WHERE id IN ({marks}) ORDER BY created_at DESC",
            tuple(analysis_ids))
        return [dict(row) for row in rows]

    def pending_count(self) -> int:
        return self._execute(
            "SELECT COUNT(*) AS n FROM analyses WHERE status IN ('queued','running')")[0]["n"]

    def unfinished(self) -> list[dict]:
        rows = self._execute(
            f"SELECT {_SUMMARY_COLUMNS} FROM analyses WHERE status IN ('queued','running')")
        return [dict(row) for row in rows]

    def delete(self, analysis_id: str) -> bool:
        with self._lock, self._db:  # same lock as complete(): no artifacts can appear in between
            existed = self._db.execute("DELETE FROM analyses WHERE id=?", (analysis_id,)).rowcount > 0
            shutil.rmtree(self.artifacts / analysis_id, ignore_errors=True)
        self.quarantine_path(analysis_id).unlink(missing_ok=True)
        return existed

    def purge_older_than(self, hours: int) -> int:
        if hours <= 0:
            return 0
        cutoff = time.time() - hours * 3600
        rows = self._execute("SELECT id FROM analyses WHERE created_at < ?", (cutoff,))
        for row in rows:
            self.delete(row["id"])
        return len(rows)

    # -- files -------------------------------------------------------------

    def quarantine_path(self, analysis_id: str) -> Path:
        return self.quarantine / analysis_id

    def artifact_path(self, analysis_id: str, name: str) -> Path:
        return self.artifacts / analysis_id / name
