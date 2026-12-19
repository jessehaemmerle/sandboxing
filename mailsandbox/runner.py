"""Run one analysis: start the isolated job, virus-scan every extracted file,
merge everything into the final report.

Trust boundary: the job process handles hostile input and may, in the worst
case, be taken over by it. Everything it hands back is therefore treated as
untrusted – file names are checked against strict patterns, sizes are capped,
symlinks are never followed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .clamav import Clamd
from .config import Settings
from .findings import all_findings, compute_verdict, finding, iter_nodes

ARTIFACT_NAME = re.compile(r"\An\d{1,4}(-p\d{1,2}\.png|-body\.html)\Z")
NODE_ID = re.compile(r"\An\d{1,4}\Z")
MAX_REPORT_BYTES = 30_000_000
MAX_ARTIFACT_BYTES = 12_000_000
MAX_ARTIFACTS_TOTAL = 120_000_000
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


@dataclass
class AnalysisResult:
    report: dict
    artifacts: dict[str, bytes]


def _works(cmd: list[str]) -> bool:
    try:
        return subprocess.run(cmd, capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


_isolation_cache: tuple[list[str], str] | None = None


def detect_isolation(settings: Settings) -> tuple[list[str], str]:
    """Find the strongest available way to cut the job off from the network.

    Returns (command prefix, label). Labels:
      "netns"      private, empty network namespace per job (unshare)
      "container"  the whole analyzer runs in a network-less container
      "none"       no isolation – document rendering is disabled then
    """
    global _isolation_cache
    if _isolation_cache is None:
        unshare = shutil.which("unshare")
        # --net: no network. --pid/--kill-child: when the job is killed, the
        # kernel takes every process it started down with it.
        flags = ["--net", "--pid", "--fork", "--kill-child"]
        if unshare and os.geteuid() == 0 and _works([unshare, *flags, "true"]):
            _isolation_cache = ([unshare, *flags, "--"], "netns")
        elif unshare and _works([unshare, "--user", "--map-root-user", *flags, "true"]):
            _isolation_cache = ([unshare, "--user", "--map-root-user", *flags, "--"], "netns")
        else:
            _isolation_cache = ([], "none")
    prefix, label = _isolation_cache
    if label == "none" and settings.network_isolated:
        return [], "container"
    return prefix, label


def _read_regular(path: Path, limit: int) -> bytes | None:
    """Read a file the job produced – regular files only, never via symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(limit + 1)[:limit]
    finally:
        os.close(fd)


def _kill_session(session_id: int) -> None:
    """Kill every process of the job's session.

    Converters started by the job (LibreOffice, Poppler) run in process
    groups of their own, so killing the job's group alone would leave a
    hanging converter behind.
    """
    for _ in range(3):
        victims = []
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/stat", "rb") as handle:
                    fields = handle.read().rsplit(b")", 1)[1].split()
                if int(fields[3]) == session_id:  # field 6 of stat: session id
                    victims.append(int(entry))
            except (OSError, IndexError, ValueError):
                continue
        if not victims:
            return
        for pid in victims:
            try:
                os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        time.sleep(0.05)


def _run_job(input_path: Path, out_dir: Path, filename: str, settings: Settings) -> tuple[bool, str, str]:
    prefix, isolation = detect_isolation(settings)
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(out_dir),
        "TMPDIR": str(out_dir),
        "LANG": "C.UTF-8",
        "MAILSANDBOX_ALLOW_RENDER": "1" if isolation != "none" else "0",
    }
    if settings.yara_extra:
        env["YARA_EXTRA_RULES"] = settings.yara_extra
    cmd = prefix + [sys.executable, "-I", "-m", "mailsandbox.analysis.job",
                    str(input_path), str(out_dir), filename]
    try:
        proc = subprocess.Popen(
            cmd, env=env, cwd=out_dir, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True,
        )
    except OSError as exc:
        return False, f"Analyseprozess konnte nicht gestartet werden: {exc}", isolation
    try:
        _, stderr = proc.communicate(timeout=settings.job_timeout)
    except subprocess.TimeoutExpired:
        # The job is its own session leader and has not been reaped yet, so
        # its pid still identifies the session unambiguously.
        _kill_session(proc.pid)
        proc.communicate()
        return False, f"Zeitlimit von {settings.job_timeout} s überschritten", isolation
    if proc.returncode != 0:
        tail = stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        return False, f"Analyseprozess beendet mit Code {proc.returncode}: {tail[0][:200]}", isolation
    return True, "", isolation


def _fallback_report(input_path: Path, filename: str, reason: str) -> dict:
    """Used when the job died: fail closed, but still let the virus scanner look."""
    import hashlib

    digest = hashlib.sha256()
    size = 0
    with open(input_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
            size += len(chunk)
    return {
        "root": {
            "id": "n1", "name": filename[:255], "size": size, "sha256": digest.hexdigest(), "md5": "",
            "type": {"kind": "unknown", "label": "Nicht bestimmt", "mime": "application/octet-stream"},
            "origin": "upload", "children": [],
            "preview": {"pages": [], "text": "", "text_label": "", "note": ""},
            "findings": [finding(
                "high", "analysis.failed",
                "Analyse abgebrochen – Datei konnte nicht geprüft werden",
                "Die Datei hat die Analyse zum Absturz gebracht oder das Zeit-/Speicherlimit "
                "gesprengt. Das passiert bei beschädigten, aber auch bei gezielt präparierten "
                "Dateien. Behandeln Sie die Datei als verdächtig. Technischer Grund: " + reason,
            )],
        },
        "truncated": True,
        "engines": {"yara": {"available": False, "rules": 0, "error": "nicht gelaufen"},
                    "render": {"enabled": False}},
        "stats": {"files": 1, "bytes": size},
    }


def _virus_scan(report: dict, nodes_dir: Path, fallback_file: Path | None, clamd: Clamd) -> dict:
    status = clamd.status()
    if not status["available"]:
        return status
    scanned = errors = 0
    for node in iter_nodes(report["root"]):
        node_id = str(node.get("id", ""))
        if not NODE_ID.match(node_id) or not node.get("size"):
            continue
        path = nodes_dir / node_id
        if fallback_file is not None:
            path = fallback_file
        elif not path.is_file() or path.is_symlink():
            continue
        outcome, detail = clamd.scan_file(path)
        scanned += 1
        if outcome == "found":
            # Heuristic/"potentially unwanted" signatures are weaker evidence
            # than a real malware signature.
            soft = detail.startswith(("Heuristics.", "PUA."))
            node.setdefault("findings", []).append(finding(
                "high" if soft else "critical", "av.detected",
                f"Virenscanner schlägt an: {detail}",
                "ClamAV hat in dieser Datei eine bekannte Schadsoftware-Signatur gefunden."
                if not soft else
                "ClamAV stuft diese Datei anhand heuristischer Merkmale als verdächtig ein.",
                [f"Signatur: {detail}"],
            ))
            node["av"] = {"result": "found", "signature": detail}
        elif outcome == "clean":
            node["av"] = {"result": "clean", "signature": ""}
        else:
            errors += 1
            node["av"] = {"result": "error", "signature": detail}
    _drop_inherited_hits(report["root"])
    status.update(scanned=scanned, errors=errors)
    return status


def _drop_inherited_hits(node: dict) -> set[str]:
    """A hit inside an attachment also fires on the archive and the mail around
    it. Keep the warning on the innermost file only; returns signatures seen below."""
    below: set[str] = set()
    for child in node.get("children", []):
        below |= _drop_inherited_hits(child)
    own = (node.get("av") or {}).get("signature", "") if (node.get("av") or {}).get("result") == "found" else ""
    if own and own in below:
        node["findings"] = [f for f in node["findings"] if f.get("code") != "av.detected"]
        node["av"]["inherited"] = True
    return below | ({own} if own else set())


def run_analysis(input_path: Path, filename: str, settings: Settings, clamd: Clamd | None = None) -> AnalysisResult:
    started = time.monotonic()
    input_path = Path(input_path).resolve()  # the job runs with a different working directory
    clamd = clamd or Clamd(settings.clamd_host, settings.clamd_port, settings.clamd_socket)
    settings.work_dir.mkdir(parents=True, exist_ok=True)
    out_dir = Path(tempfile.mkdtemp(prefix="job-", dir=settings.work_dir))
    artifacts: dict[str, bytes] = {}
    try:
        ok, error, isolation = _run_job(input_path, out_dir, filename, settings)
        report = None
        if ok:
            raw = _read_regular(out_dir / "report.json", MAX_REPORT_BYTES)
            try:
                report = json.loads(raw) if raw else None
            except ValueError:
                report = None
            if not isinstance(report, dict) or not isinstance(report.get("root"), dict):
                report, error = None, "Analyseprozess lieferte kein gültiges Ergebnis"
        job_failed = report is None
        if job_failed:
            report = _fallback_report(input_path, filename, error)

        clam_status = _virus_scan(report, out_dir / "nodes", input_path if job_failed else None, clamd)

        if not job_failed:
            total = 0
            artifacts_dir = out_dir / "artifacts"
            for name in sorted(os.listdir(artifacts_dir)) if artifacts_dir.is_dir() else []:
                if not ARTIFACT_NAME.match(name):
                    continue
                blob = _read_regular(artifacts_dir / name, MAX_ARTIFACT_BYTES)
                if blob is None or total + len(blob) > MAX_ARTIFACTS_TOTAL:
                    continue
                if name.endswith(".png") and not blob.startswith(PNG_MAGIC):
                    continue
                total += len(blob)
                artifacts[name] = blob

        engines = report.setdefault("engines", {})
        engines["clamav"] = clam_status
        engines["isolation"] = isolation
        incomplete = (bool(report.get("truncated")) or job_failed
                      or not clam_status["available"] or bool(clam_status.get("errors")))
        findings = all_findings(report["root"])
        report["findings"] = findings
        report["verdict"] = compute_verdict(findings, incomplete=incomplete)
        report["duration_ms"] = int((time.monotonic() - started) * 1000)
        return AnalysisResult(report=report, artifacts=artifacts)
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def engine_status(settings: Settings) -> dict:
    """What a health check reports about the analysis back end."""
    from .analysis.yarascan import YaraScanner

    _, isolation = detect_isolation(settings)
    return {
        "clamav": Clamd(settings.clamd_host, settings.clamd_port, settings.clamd_socket, timeout=5).status(),
        "yara": YaraScanner(settings.yara_extra or None).status(),
        "isolation": isolation,
        "render": {
            "pdf": bool(shutil.which("pdftoppm")),
            "office": bool(shutil.which("soffice") or shutil.which("libreoffice")),
            "enabled": isolation != "none",
        },
    }
