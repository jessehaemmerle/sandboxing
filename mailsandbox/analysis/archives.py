"""Unpack archives in memory with hard limits (no path is ever written by name)."""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
import zlib

from ..findings import finding

MAX_MEMBERS = 60
MAX_MEMBER_BYTES = 60_000_000
MAX_RATIO = 250  # anything denser is treated as a decompression bomb


def _read_capped(stream, limit: int) -> tuple[bytes, bool]:
    data = stream.read(limit + 1)
    return data[:limit], len(data) > limit


def unpack_zip(data: bytes) -> tuple[list[dict], list[tuple[str, bytes]]]:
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
        skipped_bomb = 0
        for info in infos:
            if info.flag_bits & 0x1:
                continue
            if len(members) >= MAX_MEMBERS:
                findings.append(finding(
                    "low", "archive.many-files",
                    f"Archiv enthält {len(infos)} Dateien – nur die ersten {MAX_MEMBERS} wurden geprüft"))
                break
            ratio = info.file_size / max(info.compress_size, 1)
            if info.file_size > MAX_MEMBER_BYTES or (ratio > MAX_RATIO and info.file_size > 5_000_000):
                skipped_bomb += 1
                continue
            try:
                with zf.open(info) as stream:
                    blob, truncated = _read_capped(stream, MAX_MEMBER_BYTES)
            except (RuntimeError, zipfile.BadZipFile, zlib.error, OSError, NotImplementedError):
                findings.append(finding(
                    "low", "archive.unreadable", "Archiv-Eintrag ließ sich nicht entpacken", "",
                    [info.filename]))
                continue
            if truncated:
                skipped_bomb += 1
                continue
            members.append((info.filename, blob))
        if skipped_bomb:
            findings.append(finding(
                "medium", "archive.bomb",
                "Archiv enthält extrem stark komprimierte oder übergroße Dateien",
                f"{skipped_bomb} Einträge wurden nicht entpackt (möglicher „Zip-Bomben“-Versuch, "
                "um Scanner lahmzulegen).",
            ))
    return findings, members


def unpack_gzip(data: bytes, name: str) -> tuple[list[dict], list[tuple[str, bytes]]]:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            blob, truncated = _read_capped(stream, MAX_MEMBER_BYTES)
    except (OSError, EOFError, zlib.error) as exc:
        return [finding("low", "archive.broken", "gzip-Datei ist beschädigt", type(exc).__name__)], []
    if truncated:
        return [finding("medium", "archive.bomb", "gzip-Datei entpackt sich auf eine übergroße Datei")], []
    inner = name[:-3] if name.lower().endswith(".gz") else name + ".entpackt"
    if name.lower().endswith(".tgz"):
        inner = name[:-4] + ".tar"
    return [], [(inner or "inhalt", blob)]


def unpack_tar(data: bytes) -> tuple[list[dict], list[tuple[str, bytes]]]:
    findings: list[dict] = []
    members: list[tuple[str, bytes]] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            for info in tf:
                if not info.isfile():
                    continue
                if len(members) >= MAX_MEMBERS:
                    findings.append(finding(
                        "low", "archive.many-files",
                        f"Nur die ersten {MAX_MEMBERS} Dateien des Archivs wurden geprüft"))
                    break
                if info.size > MAX_MEMBER_BYTES:
                    findings.append(finding(
                        "low", "archive.large-member", "Übergroßer Archiv-Eintrag wurde übersprungen",
                        "", [info.name]))
                    continue
                stream = tf.extractfile(info)
                if stream is not None:
                    members.append((info.name, stream.read(MAX_MEMBER_BYTES)))
    except (tarfile.TarError, OSError, EOFError) as exc:
        findings.append(finding("low", "archive.broken", "TAR-Archiv ist beschädigt", type(exc).__name__))
    return findings, members


OPAQUE_KINDS = {"rar", "7z", "cab", "bzip2", "xz", "iso", "vhd"}


def opaque_finding(label: str) -> dict:
    return finding(
        "low", "archive.not-unpacked",
        f"{label}: Inhalt wird nicht einzeln aufgeschlüsselt",
        "Dieses Format wird nur als Ganzes vom Virenscanner geprüft; die enthaltenen "
        "Dateien erscheinen hier nicht einzeln.",
    )
