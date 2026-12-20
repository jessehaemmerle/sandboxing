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
from .filetype import extension, name_findings, sniff
from .htmlsafe import sanitize_mail_html
from .mailparse import parse_eml, parse_msg
from .yarascan import YaraScanner

_IMAGE_KINDS = {"png", "jpeg", "gif", "webp", "bmp", "tiff"}
_OOXML_KINDS = {"docx", "xlsx", "pptx", "ooxml"}
_OLE_DOC_KINDS = {"doc", "xls", "ppt"}
_ZIP_KINDS = {"zip", "jar", "apk"}
_TEXT_KINDS = {"text", "xml", "svg", "script", "html"}
# Findings that mean "part of this file was not examined". They make the whole
# report incomplete, so it can never be shown as plain "clean".
INCOMPLETE_CODES = {
    "archive.unchecked", "archive.bomb", "archive.not-unpacked", "archive.encrypted",
    "office.encrypted", "pdf.too-large", "link.too-many", "analysis.limit", "analysis.too-deep",
}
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
        if any(f["code"] in INCOMPLETE_CODES for f in node["findings"]):
            ctx.truncated = True
    except Exception as exc:
        ctx.truncated = True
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


def _text_of(data: bytes, limit: int = 2_000_000) -> str:
    head = data[:limit]
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        return head.decode("utf-16", "replace")
    return head.decode("utf-8", "replace")


# -- one handler per family of formats ----------------------------------------

def _h_mail(ctx, node, data, depth, primary):
    _analyze_mail(ctx, node, data, node["type"]["kind"] if primary else "eml", depth)


def _h_ooxml(ctx, node, data, depth, primary):
    _apply_document(ctx, node, documents.analyze_ooxml(data, node["name"]), depth)
    if primary:
        kind = node["type"]["kind"]
        _render(ctx, node, render.render_office, data, kind if kind != "ooxml" else "docx",
                ctx.work, ctx.artifacts, node["id"])


def _h_ole(ctx, node, data, depth, primary):
    _apply_document(ctx, node, documents.analyze_ole(data, node["name"]), depth)
    if primary and node["type"]["kind"] in _OLE_DOC_KINDS:
        _render(ctx, node, render.render_office, data, node["type"]["kind"], ctx.work, ctx.artifacts, node["id"])
    else:
        _set_text(node, render.hexdump(data), "Hex-Ansicht (Dateianfang)")


def _h_rtf(ctx, node, data, depth, primary):
    _apply_document(ctx, node, documents.analyze_rtf(data, node["name"]), depth)
    if primary:
        _render(ctx, node, render.render_office, data, "rtf", ctx.work, ctx.artifacts, node["id"])


def _h_odf(ctx, node, data, depth, primary):
    if primary:
        _render(ctx, node, render.render_office, data, "odf", ctx.work, ctx.artifacts, node["id"])


def _h_pdf(ctx, node, data, depth, primary):
    _apply_document(ctx, node, documents.analyze_pdf(data, node["name"]), depth)
    if primary:
        _render(ctx, node, render.render_pdf, data, ctx.work, ctx.artifacts, node["id"])


def _archive_budget(ctx) -> int:
    return max(0, min(archives.MAX_ARCHIVE_BYTES, ctx.limits.max_total_bytes - ctx.total_bytes))


def _h_zip(ctx, node, data, depth, primary):
    findings, members = archives.unpack_zip(data, _archive_budget(ctx))
    if not primary:
        # Only reached for polyglots / mislabelled files: a broken-archive note
        # would just be noise there.
        findings = [f for f in findings if f["code"] != "archive.broken"]
    node["findings"] += findings
    _add_children(ctx, node, members, "archive", depth)


def _h_gzip(ctx, node, data, depth, primary):
    findings, members = archives.unpack_gzip(data, node["name"], _archive_budget(ctx))
    node["findings"] += findings
    _add_children(ctx, node, members, "archive", depth)


def _h_tar(ctx, node, data, depth, primary):
    findings, members = archives.unpack_tar(data, _archive_budget(ctx))
    node["findings"] += findings
    _add_children(ctx, node, members, "archive", depth)


def _h_opaque(ctx, node, data, depth, primary):
    node["findings"].append(archives.opaque_finding(node["type"]["label"]))
    _set_text(node, render.hexdump(data), "Hex-Ansicht (Dateianfang)")


def _h_image(ctx, node, data, depth, primary):
    _render(ctx, node, render.render_image, data, ctx.artifacts, node["id"])
    if ctx.allow_render and not node["preview"]["pages"] and node["preview"]["note"].startswith("Für"):
        node["findings"].append(finding(
            "low", "image.undecodable", "Bild ließ sich nicht dekodieren",
            "Die Datei ist beschädigt oder kein echtes Bild.",
        ))


def _h_html(ctx, node, data, depth, primary):
    parsed = urls.parse_html(_text_of(data))
    records, link_findings = urls.assess_links(parsed.links)
    node["links"] = records
    node["findings"] += link_findings
    if node["origin"] != "upload":
        node["findings"].append(finding(
            "medium", "html.attachment", "HTML-Datei als Anhang",
            "Angehängte HTML-Dateien öffnen sich im Browser und werden sehr häufig für "
            "gefälschte Anmeldeseiten benutzt. Hier wird nur der Quelltext gezeigt.",
        ))
    if parsed.active_tags or parsed.meta_refresh or any(f["password"] for f in parsed.forms):
        node["findings"].append(finding(
            "medium", "html.active",
            "HTML-Datei enthält Skripte, Weiterleitungen oder ein Passwortfeld",
            "Beim Öffnen im Browser würde die Datei Code ausführen, weiterleiten oder "
            "Zugangsdaten abfragen.",
            sorted(parsed.active_tags) + parsed.meta_refresh[:1]
            + (["Passwortfeld"] if any(f["password"] for f in parsed.forms) else []),
        ))
    _set_text(node, render.text_preview(data), "Quelltext (wird nicht ausgeführt)")


def _h_text(ctx, node, data, depth, primary):
    _set_text(node, render.text_preview(data), "Textinhalt")


def _h_binary(ctx, node, data, depth, primary):
    _set_text(node, render.hexdump(data), "Hex-Ansicht (Dateianfang)")


_HANDLERS = {
    "mail": _h_mail, "ooxml": _h_ooxml, "ole": _h_ole, "rtf": _h_rtf, "odf": _h_odf,
    "pdf": _h_pdf, "zip": _h_zip, "gzip": _h_gzip, "tar": _h_tar, "opaque": _h_opaque,
    "image": _h_image, "html": _h_html, "text": _h_text, "binary": _h_binary,
}
_FAMILY_OF_KIND = {
    "eml": "mail", "msg": "mail", "ole": "ole", "rtf": "rtf", "odf": "odf", "pdf": "pdf",
    "gzip": "gzip", "tar": "tar", "html": "html", "empty": "",
    **dict.fromkeys(_OOXML_KINDS, "ooxml"), **dict.fromkeys(_OLE_DOC_KINDS, "ole"),
    **dict.fromkeys(_ZIP_KINDS, "zip"), **dict.fromkeys(archives.OPAQUE_KINDS, "opaque"),
    **dict.fromkeys(_IMAGE_KINDS, "image"), **dict.fromkeys(("text", "xml", "svg", "script"), "text"),
}
# What a file *claims* to be. The program that opens it on the victim's
# machine is chosen by the extension, so that reading is analysed as well.
_FAMILY_OF_EXT = {
    "eml": "mail", "htm": "html", "html": "html", "xhtml": "html", "shtml": "html", "hta": "html",
    "svg": "html", "pdf": "pdf", "zip": "zip", "jar": "zip", "rtf": "rtf",
    **dict.fromkeys(("docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltm", "xlsb", "pptx", "pptm", "ppsx"), "ooxml"),
    **dict.fromkeys(("doc", "dot", "xls", "xlt", "ppt", "pps"), "ole"),
}
_ACTIVE_MARKUP = re.compile(rb"<\s*(script|form|iframe|object|embed|meta|base|a\s|img\s|svg)|\bon[a-z]{3,20}\s*=", re.IGNORECASE)


def _ends_with_zip(data: bytes) -> bool:
    """True if the file ends exactly with a ZIP end record – i.e. archive
    tools would open the whole file as a ZIP, whatever it starts with."""
    tail = data[-66_000:]
    pos = tail.rfind(b"PK\x05\x06")
    if pos == -1 or pos + 22 > len(tail):
        return False
    comment_length = int.from_bytes(tail[pos + 20:pos + 22], "little")
    return pos + 22 + comment_length == len(tail)


def _families(node: dict, data: bytes) -> list[str]:
    """Primary family (by content) plus every other way the file could be read.

    A file can be valid in several formats at once ("polyglot"), and content
    sniffing can be steered by the sender. So nothing is decided by a single
    guess: the content type, the claimed extension and tell-tale structures
    inside the data each add their own analysis.
    """
    kind = node["type"]["kind"]
    primary = _FAMILY_OF_KIND.get(kind, "binary")
    families = [primary] if primary else []
    claimed = _FAMILY_OF_EXT.get(extension(node["name"]))
    if claimed and (claimed != "ole" or data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        families.append(claimed)
    if b"%PDF-" in data[:1024]:
        families.append("pdf")
    if primary not in ("zip", "ooxml", "odf") and _ends_with_zip(data):
        families.append("zip")   # e.g. a program or picture with an archive appended
    if primary == "text" and node["type"]["kind"] != "xml" and _ACTIVE_MARKUP.search(data[:2_000_000]):
        families.append("html")
    seen: list[str] = []
    for family in families:
        if family not in seen:
            seen.append(family)
    return seen


def _dispatch(ctx: Context, node: dict, data: bytes, depth: int) -> None:
    families = _families(node, data)
    for index, family in enumerate(families):
        try:
            _HANDLERS[family](ctx, node, data, depth, index == 0)
        except Exception as exc:
            if index == 0:
                raise
            node["findings"].append(finding(
                "low", "analysis.secondary-error",
                "Zusatzprüfung abgebrochen", f"{family}: {type(exc).__name__}"))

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
    hint = (_PASSWORD_HINT.search(mail.text) or _PASSWORD_HINT.search(mail.html)) if locked else None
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
