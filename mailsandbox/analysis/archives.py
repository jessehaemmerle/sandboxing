"""Unpack archives in memory with hard limits (no path is ever written by name).

Rule for everything in here: whatever is *not* unpacked and analysed must be
reported. A skipped entry is never silently treated as harmless.
"""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
import zlib

from ..findings import finding
from .filetype import CONTAINER_EXT, EXECUTABLE_EXT, extension

MAX_MEMBERS = 100
MAX_MEMBER_BYTES = 60_000_000
MAX_ARCHIVE_BYTES = 250_000_000  # total unpacked size taken from one archive
MAX_RATIO = 250  # anything denser is treated as a decompression bomb


def _read_capped(stream, limit: int) -> tuple[bytes, bool]:
    data = stream.read(limit + 1)
    return data[:limit], len(data) > limit


def unchecked_findings(names: list[str], reason: str) -> list[dict]:
    """Findings for archive entries that could not be analysed."""
    if not names:
        return []
    out = [finding(
        "medium", "archive.unchecked",
        f"{len(names)} Archiv-Eintrag/Einträge nicht geprüft",
        f"{reason} Diese Dateien wurden weder entpackt noch einzeln untersucht – "
        "das Ergebnis ist insoweit unvollständig.",
        names[:10],
    )]
    risky = [n for n in names if extension(n) in EXECUTABLE_EXT | CONTAINER_EXT]
    if risky:
        out.append(finding(
            "high", "archive.unchecked-executable",
            "Ungeprüfte ausführbare Datei im Archiv",
            "Unter den nicht geprüften Einträgen sind Dateien mit ausführbarer Endung. "
            "Viele harmlose Dateien davor oder ein exotisches Packverfahren sind ein "
            "bekannter Trick, um genau solche Dateien an Scannern vorbeizubringen.",
            risky[:10],
        ))
    return out


def unpack_zip(data: bytes, budget: int = MAX_ARCHIVE_BYTES) -> tuple[list[dict], list[tuple[str, bytes]]]:
    findings: list[dict] = []
    members: list[tuple[str, bytes]] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return [finding("low", "archive.broken", "Archiv ist beschädigt", type(exc).__name__)], members

    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        encrypted = [i.filename for i in infos if i.flag_bits & 0x1]
        if encrypted:
            findings.append(finding(
                "high", "archive.encrypted",
                "Passwortgeschütztes Archiv – Inhalt nicht prüfbar",
                "Kein Virenscanner kann in ein verschlüsseltes Archiv hineinsehen. "
                "Angreifer nutzen das gezielt und nennen das Passwort im Mailtext. "
                "Enthaltene Dateinamen:",
                encrypted[:10],
            ))
        over_count: list[str] = []
        over_size: list[str] = []
        bombs: list[str] = []
        unreadable: list[str] = []
        for info in infos:
            if info.flag_bits & 0x1:
                continue
            if len(members) >= MAX_MEMBERS:
                over_count.append(info.filename)
                continue
            ratio = info.file_size / max(info.compress_size, 1)
            if ratio > MAX_RATIO and info.file_size > 5_000_000:
                bombs.append(info.filename)
                continue
            if info.file_size > MAX_MEMBER_BYTES or info.file_size > budget:
                over_size.append(info.filename)
                continue
            try:
                with zf.open(info) as stream:
                    blob, truncated = _read_capped(stream, min(MAX_MEMBER_BYTES, budget))
            except (RuntimeError, zipfile.BadZipFile, zlib.error, OSError, NotImplementedError, EOFError):
                unreadable.append(info.filename)
                continue
            if truncated:  # the declared size was a lie
                bombs.append(info.filename)
                continue
            budget -= len(blob)
            members.append((info.filename, blob))

        if bombs:
            findings.append(finding(
                "medium", "archive.bomb",
                "Archiv enthält extrem stark komprimierte Dateien",
                f"{len(bombs)} Einträge wurden nicht entpackt (möglicher „Zip-Bomben“-Versuch, "
                "um Scanner lahmzulegen).",
                bombs[:10],
            ))
        findings += unchecked_findings(bombs, "Die Einträge sind extrem stark komprimiert.")
        findings += unchecked_findings(over_size, "Die Einträge sind zu groß für eine Einzelprüfung.")
        findings += unchecked_findings(
            over_count, f"Das Archiv enthält {len(infos)} Dateien; geprüft werden höchstens {MAX_MEMBERS}.")
        findings += unchecked_findings(
            unreadable, "Die Einträge verwenden ein nicht unterstütztes Packverfahren oder sind beschädigt.")

        # Two archives glued together: unpackers disagree about which one they
        # show, so the first one is a hiding place. Hand it on for analysis.
        first = min((i.header_offset for i in zf.infolist()), default=0)
        prefix = data[:first]
        if b"PK\x05\x06" in prefix or b"PK\x03\x04" in prefix:
            findings.append(finding(
                "high", "archive.hidden-archive",
                "Datei enthält ein zweites, verstecktes Archiv",
                "Vor dem sichtbaren Archiv liegt ein weiteres. Je nach Entpack-Programm "
                "kommt ein anderer Inhalt zum Vorschein – ein Trick, um Scanner zu täuschen.",
            ))
            members.append(("versteckter-archivteil.zip", prefix))
    return findings, members


def unpack_gzip(data: bytes, name: str, budget: int = MAX_ARCHIVE_BYTES) -> tuple[list[dict], list[tuple[str, bytes]]]:
    limit = min(MAX_MEMBER_BYTES, budget)
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            blob, truncated = _read_capped(stream, limit)
    except (OSError, EOFError, zlib.error) as exc:
        return [finding("low", "archive.broken", "gzip-Datei ist beschädigt", type(exc).__name__)], []
    if truncated:
        return [finding("medium", "archive.bomb", "gzip-Datei entpackt sich auf eine übergroße Datei"),
                *unchecked_findings([name], "Der entpackte Inhalt ist zu groß.")], []
    inner = name[:-3] if name.lower().endswith(".gz") else name + ".entpackt"
    if name.lower().endswith(".tgz"):
        inner = name[:-4] + ".tar"
    return [], [(inner or "inhalt", blob)]


def unpack_tar(data: bytes, budget: int = MAX_ARCHIVE_BYTES) -> tuple[list[dict], list[tuple[str, bytes]]]:
    findings: list[dict] = []
    members: list[tuple[str, bytes]] = []
    skipped: list[str] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            for info in tf:
                if not info.isfile():
                    continue
                if len(members) >= MAX_MEMBERS or info.size > min(MAX_MEMBER_BYTES, budget):
                    skipped.append(info.name)
                    if len(skipped) > 2000:
                        break
                    continue
                stream = tf.extractfile(info)
                if stream is not None:
                    blob = stream.read(MAX_MEMBER_BYTES)
                    budget -= len(blob)
                    members.append((info.name, blob))
    except (tarfile.TarError, OSError, EOFError) as exc:
        findings.append(finding("low", "archive.broken", "TAR-Archiv ist beschädigt", type(exc).__name__))
    findings += unchecked_findings(skipped, "Zu viele oder zu große Einträge.")
    return findings, members


OPAQUE_KINDS = {"rar", "7z", "cab", "bzip2", "xz", "iso", "vhd"}


def opaque_finding(label: str) -> dict:
    return finding(
        "medium", "archive.not-unpacked",
        f"{label}: Inhalt wurde nicht einzeln geprüft",
        "Dieses Format wird nur als Ganzes vom Virenscanner geprüft. Welche Dateien "
        "darin stecken, ist hier nicht sichtbar – das Ergebnis ist insoweit unvollständig.",
    )
