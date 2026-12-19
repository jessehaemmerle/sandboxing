"""Recursive analysis of one uploaded file into a tree of "nodes".

Every file – the upload itself, each attachment, each archive member, each
object embedded in a document – becomes one node:

    {id, name, size, sha256, md5, type{kind,label,mime}, origin,
     findings[], children[], preview{pages[], text, text_label, note},
     email{...}?, links[]?}

The raw bytes of every node are also written to <out>/nodes/<id> so the
parent process can hand them to the virus scanner without parsing them.
"""

from __future__ import annotations

import base64
import hashlib
import re
import time
from dataclasses import dataclass
from pathlib import Path

from ..findings import finding
from . import archives, documents, mailchecks, render, urls
from .filetype import name_findings, sniff
from .htmlsafe import sanitize_mail_html
from .mailparse import parse_eml, parse_msg
from .yarascan import YaraScanner

_IMAGE_KINDS = {"png", "jpeg", "gif", "webp", "bmp", "tiff"}
_OOXML_KINDS = {"docx", "xlsx", "pptx", "ooxml"}
_OLE_DOC_KINDS = {"doc", "xls", "ppt"}
_ZIP_KINDS = {"zip", "jar", "apk"}
_TEXT_KINDS = {"text", "xml", "svg", "script", "html"}
_PASSWORD_HINT = re.compile(r"(?i)\b(passwor[dt]|kennwort|pass\s*code|pwd|pw)\b\s*[:=]?\s*\S+")


@dataclass
class Limits:
    max_depth: int = 6
    max_nodes: int = 120
    max_total_bytes: int = 600_000_000
    max_renders: int = 12
    max_seconds: float = 150.0


class Context:
    def __init__(self, out_dir: Path, work_dir: Path, *, allow_render: bool,
                 yara_extra: str | None = None, limits: Limits | None = None) -> None:
        self.limits = limits or Limits()
        self.artifacts = out_dir / "artifacts"
        self.nodes = out_dir / "nodes"
        self.work = work_dir
        for directory in (self.artifacts, self.nodes, self.work):
            directory.mkdir(parents=True, exist_ok=True)
        self.allow_render = allow_render
        self.yara = YaraScanner(yara_extra)
        self.node_count = 0
        self.total_bytes = 0
        self.renders = 0
        self.truncated = False
        self.started = time.monotonic()

    def out_of_time(self) -> bool:
        return time.monotonic() - self.started > self.limits.max_seconds

    def can_render(self) -> bool:
        if not self.allow_render or self.out_of_time() or self.renders >= self.limits.max_renders:
            return False
        self.renders += 1
        return True


def _display_name(name: str) -> str:
    name = (name or "").replace("\x00", "")
    return name[:255] or "unbenannt"


def analyze_file(ctx: Context, data: bytes, name: str, origin: str = "upload", depth: int = 0) -> dict:
    ctx.node_count += 1
    ctx.total_bytes += len(data)
    node_id = f"n{ctx.node_count}"
    name = _display_name(name)
    ftype = sniff(data)
    node = {
        "id": node_id,
        "name": name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        "type": ftype.as_dict(),
        "origin": origin,
        "findings": [],
        "children": [],
        "preview": {"pages": [], "text": "", "text_label": "", "note": ""},
    }
    (ctx.nodes / node_id).write_bytes(data)

    node["findings"] += name_findings(name, ftype)
    node["findings"] += ctx.yara.scan(data)
    try:
        _dispatch(ctx, node, data, depth)
    except Exception as exc:
        # A parser choking on a file is itself a signal, and must never hide
        # the rest of the report.
        node["findings"].append(finding(
            "medium", "analysis.error",
            "Datei ließ sich nicht vollständig auswerten",
            "Die Analyse dieser Datei ist mit einem Fehler abgebrochen "
            f"({type(exc).__name__}). Präparierte Dateien lösen das teils absichtlich aus.",
        ))
    return node


def _add_children(ctx: Context, node: dict, members: list[tuple[str, bytes]], origin: str, depth: int) -> None:
    if not members:
        return
    if depth + 1 > ctx.limits.max_depth:
        ctx.truncated = True
        node["findings"].append(finding(
            "medium", "analysis.too-deep",
            "Zu tief verschachtelt – innere Dateien wurden nicht geprüft",
            "Vielfach ineinander verpackte Dateien sind ein Versuch, Scanner zu umgehen.",
        ))
        return
    for member_name, blob in members:
        if (ctx.node_count >= ctx.limits.max_nodes
                or ctx.total_bytes + len(blob) > ctx.limits.max_total_bytes
                or ctx.out_of_time()):
            ctx.truncated = True
            node["findings"].append(finding(
                "medium", "analysis.limit",
                "Analyse-Limit erreicht – nicht alle enthaltenen Dateien wurden geprüft",
                "Zu viele oder zu große enthaltene Dateien. Das Ergebnis ist unvollständig.",
            ))
            return
        node["children"].append(analyze_file(ctx, blob, member_name, origin, depth + 1))


def _set_text(node: dict, text: str, label: str) -> None:
    if text and not node["preview"]["text"]:
        node["preview"]["text"] = text
        node["preview"]["text_label"] = label


def _render(ctx: Context, node: dict, how, *args) -> None:
    if not ctx.allow_render:
        node["preview"]["note"] = (
            "Bildvorschau deaktiviert: Die Analyse-Umgebung ist nicht vom Netzwerk isoliert.")
        return
    if not ctx.can_render():
        node["preview"]["note"] = "Keine Bildvorschau (Limit pro Analyse erreicht)."
        return
    pages = how(*args)
    node["preview"]["pages"] = pages
    if not pages:
        node["preview"]["note"] = "Für diese Datei konnte keine Bildvorschau erzeugt werden."


def _apply_document(ctx: Context, node: dict, result: tuple[list[dict], dict], depth: int) -> None:
    findings, extras = result
    node["findings"] += findings
    if extras.get("text"):
        _set_text(node, extras["text"], "Makro-Quelltext")
    if extras.get("links"):
        records, link_findings = urls.assess_links(extras["links"])
        node["links"] = records
        node["findings"] += link_findings
    _add_children(ctx, node, extras.get("children", []), "embedded", depth)


def _dispatch(ctx: Context, node: dict, data: bytes, depth: int) -> None:
    kind = node["type"]["kind"]
    name = node["name"]
    out = ctx.artifacts

    if kind in ("eml", "msg"):
        _analyze_mail(ctx, node, data, kind, depth)
    elif kind in _OOXML_KINDS:
        _apply_document(ctx, node, documents.analyze_ooxml(data, name), depth)
        _render(ctx, node, render.render_office, data, kind if kind != "ooxml" else "docx", ctx.work, out, node["id"])
    elif kind in _OLE_DOC_KINDS:
        _apply_document(ctx, node, documents.analyze_ole(data, name), depth)
        _render(ctx, node, render.render_office, data, kind, ctx.work, out, node["id"])
    elif kind == "ole":
        _apply_document(ctx, node, documents.analyze_ole(data, name), depth)
        _set_text(node, render.hexdump(data), "Hex-Ansicht (Dateianfang)")
    elif kind == "rtf":
        _apply_document(ctx, node, documents.analyze_rtf(data, name), depth)
        _render(ctx, node, render.render_office, data, kind, ctx.work, out, node["id"])
    elif kind == "odf":
        _render(ctx, node, render.render_office, data, kind, ctx.work, out, node["id"])
    elif kind == "pdf":
        _apply_document(ctx, node, documents.analyze_pdf(data, name), depth)
        _render(ctx, node, render.render_pdf, data, ctx.work, out, node["id"])
    elif kind in _ZIP_KINDS:
        findings, members = archives.unpack_zip(data)
        node["findings"] += findings
        _add_children(ctx, node, members, "archive", depth)
    elif kind == "gzip":
        findings, members = archives.unpack_gzip(data, name)
        node["findings"] += findings
        _add_children(ctx, node, members, "archive", depth)
    elif kind == "tar":
        findings, members = archives.unpack_tar(data)
        node["findings"] += findings
        _add_children(ctx, node, members, "archive", depth)
    elif kind in archives.OPAQUE_KINDS:
        node["findings"].append(archives.opaque_finding(node["type"]["label"]))
        _set_text(node, render.hexdump(data), "Hex-Ansicht (Dateianfang)")
    elif kind in _IMAGE_KINDS:
        _render(ctx, node, render.render_image, data, out, node["id"])
        if ctx.allow_render and not node["preview"]["pages"] and node["preview"]["note"].startswith("Für"):
            node["findings"].append(finding(
                "low", "image.undecodable", "Bild ließ sich nicht dekodieren",
                "Die Datei ist beschädigt oder kein echtes Bild.",
            ))
    elif kind == "html":
        parsed = urls.parse_html(data[:2_000_000].decode("utf-8", "replace"))
        records, link_findings = urls.assess_links(parsed.links)
        node["links"] = records
        node["findings"] += link_findings
        if node["origin"] != "upload":
            node["findings"].append(finding(
                "medium", "html.attachment", "HTML-Datei als Anhang",
                "Angehängte HTML-Dateien öffnen sich im Browser und werden sehr häufig für "
                "gefälschte Anmeldeseiten benutzt. Hier wird nur der Quelltext gezeigt.",
            ))
        _set_text(node, render.text_preview(data), "Quelltext (wird nicht ausgeführt)")
    elif kind in _TEXT_KINDS:
        _set_text(node, render.text_preview(data), "Textinhalt")
    elif kind != "empty":
        _set_text(node, render.hexdump(data), "Hex-Ansicht (Dateianfang)")


def _data_uri(path: Path, budget: list[int]) -> str:
    try:
        size = path.stat().st_size
        if size > 1_500_000 or size > budget[0]:
            return ""
        budget[0] -= size
        return "data:image/png;base64," + base64.b64encode(path.read_bytes()).decode("ascii")
    except OSError:
        return ""


def _analyze_mail(ctx: Context, node: dict, data: bytes, kind: str, depth: int) -> None:
    try:
        mail = parse_eml(data) if kind == "eml" else parse_msg(data)
    except Exception as exc:
        node["findings"].append(finding(
            "medium", "mail.parse-error", "Nachricht ließ sich nicht lesen",
            f"Die Datei ist beschädigt oder kein gültiges Nachrichtenformat ({type(exc).__name__}).",
        ))
        _set_text(node, render.hexdump(data), "Hex-Ansicht (Dateianfang)")
        return

    if kind == "msg" and not mail.raw_headers:
        # Never left Outlook (draft, internal item): there is no sender data to judge.
        auth = mailchecks.parse_auth_results([])
    else:
        auth, findings = mailchecks.header_findings(mail.headers)
        node["findings"] += findings

    raw_links: list[dict] = []
    remote_blocked = 0
    if mail.html:
        parsed = urls.parse_html(mail.html)
        remote_blocked = len(parsed.remote_images)
        raw_links += parsed.links
        node["findings"] += mailchecks.body_findings(parsed)
    known = {link["url"] for link in raw_links}
    raw_links += [link for link in urls.links_from_text(mail.text) if link["url"] not in known]
    records, link_findings = urls.assess_links(raw_links)
    node["findings"] += link_findings

    members = [(part.name, part.data) for part in mail.parts]
    before = len(node["children"])
    _add_children(ctx, node, members, "attachment", depth)
    cid_images: dict[str, str] = {}
    budget = [6_000_000]
    for part, child in zip(mail.parts, node["children"][before:]):
        if part.inline or part.content_id:
            child["origin"] = "inline"
        pages = child["preview"]["pages"]
        if part.content_id and pages and child["type"]["kind"] in _IMAGE_KINDS:
            uri = _data_uri(ctx.artifacts / pages[0], budget)
            if uri:
                cid_images[part.content_id] = uri

    locked = [
        child["name"] for child in node["children"]
        if any(f["code"] in ("archive.encrypted", "office.encrypted") for f in child["findings"])
    ]
    body_plain = mail.text or re.sub(r"<[^>]+>", " ", mail.html)
    hint = _PASSWORD_HINT.search(body_plain) if locked else None
    if hint:
        node["findings"].append(finding(
            "high", "mail.password-in-body",
            "Passwort für verschlüsselten Anhang steht im Mailtext",
            "Der Anhang ist verschlüsselt und damit für Scanner unsichtbar, das Passwort "
            "wird gleich mitgeliefert – eine verbreitete Methode, Schadsoftware durch "
            "Mail-Filter zu bringen.",
            locked[:3],
        ))

    body_artifact = ""
    if mail.html:
        try:
            safe_html, _ = sanitize_mail_html(mail.html, cid_images)
            body_artifact = f"{node['id']}-body.html"
            (ctx.artifacts / body_artifact).write_text(safe_html, encoding="utf-8")
        except Exception as exc:
            body_artifact = ""
            mail.notes.append(f"HTML-Ansicht konnte nicht erzeugt werden ({type(exc).__name__}).")

    node["email"] = {
        "headers": mail.headers,
        "auth": auth,
        "raw_headers": mail.raw_headers,
        "text": mail.text[:200_000],
        "body_artifact": body_artifact,
        "remote_images_blocked": remote_blocked,
        "links": records,
        "notes": mail.notes,
    }
