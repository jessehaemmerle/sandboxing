"""YARA scanning with the bundled rules plus optional site-specific ones."""

from __future__ import annotations

import os
from pathlib import Path

from ..findings import SEVERITIES, finding

RULES_DIR = Path(__file__).parent / "rules"


class YaraScanner:
    def __init__(self, extra_dir: str | None = None) -> None:
        self.rules = None
        self.rule_count = 0
        self.error = ""
        try:
            import yara
        except ImportError:
            self.error = "yara-python ist nicht installiert"
            return
        sources: dict[str, str] = {}
        dirs = [RULES_DIR]
        if extra_dir and os.path.isdir(extra_dir):
            dirs.append(Path(extra_dir))
        for directory in dirs:
            for path in sorted(directory.glob("*.yar")) + sorted(directory.glob("*.yara")):
                sources[f"{directory.name}_{path.stem}"] = str(path)
        try:
            self.rules = yara.compile(filepaths=sources)
            self.rule_count = sum(1 for _ in self.rules)
        except Exception as exc:  # a broken custom rule must be visible, not fatal
            self.error = f"YARA-Regeln fehlerhaft: {exc}"[:300]
            try:
                bundled = {k: v for k, v in sources.items() if k.startswith(RULES_DIR.name + "_")}
                self.rules = yara.compile(filepaths=bundled)
                self.rule_count = sum(1 for _ in self.rules)
            except Exception:
                self.rules = None

    def status(self) -> dict:
        return {"available": self.rules is not None, "rules": self.rule_count, "error": self.error}

    def scan(self, data: bytes) -> list[dict]:
        if self.rules is None or not data:
            return []
        try:
            matches = self.rules.match(data=data, timeout=20)
        except Exception as exc:
            return [finding("low", "yara.error", "YARA-Prüfung abgebrochen", type(exc).__name__)]
        out = []
        for match in matches:
            meta = match.meta or {}
            severity = meta.get("severity", "medium")
            if severity not in SEVERITIES:
                severity = "medium"
            out.append(finding(
                severity, f"yara.{match.rule}",
                meta.get("title") or f"YARA-Regel „{match.rule}“ hat angeschlagen",
                meta.get("detail") or meta.get("description", ""),
                [f"Regel: {match.rule}"],
            ))
        return out
