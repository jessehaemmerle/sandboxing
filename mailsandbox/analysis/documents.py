"""Static checks for Office documents, RTF and PDF.

Each function returns (findings, extras) where extras may contain
  "children": [(name, bytes), ...]   embedded files to analyse recursively
  "links":    [{"url", "text"}, ...] URLs found inside the document
  "text":     str                    e.g. macro source for the preview
"""

from __future__ import annotations

import io
import re
import zipfile
import zlib

from ..findings import finding

MAX_EMBEDDED = 20
MAX_MEMBER_BYTES = 30_000_000


# --------------------------------------------------------------------------
# Office: VBA macros (all formats olevba understands)
# --------------------------------------------------------------------------

def _macro_findings(data: bytes, name: str) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    extras: dict = {}
    try:
        from oletools.mraptor import MacroRaptor
        from oletools.olevba import VBA_Parser
    except ImportError:
        return [finding("info", "office.no-engine", "Makro-Analyse nicht verfügbar (oletools fehlt)")], extras

    parser = None
    try:
        parser = VBA_Parser(name or "dokument", data=data)
        if not parser.detect_vba_macros():
            return findings, extras
        code_parts = []
        for _, _, vba_filename, vba_code in parser.extract_all_macros():
            if isinstance(vba_code, bytes):
                vba_code = vba_code.decode("utf-8", "replace")
            code_parts.append(f"' ===== {vba_filename} =====\n{vba_code}")
        code = "\n\n".join(code_parts)
        extras["text"] = code[:20_000]

        keywords: dict[str, list[str]] = {}
        try:
            for kind, keyword, _description in parser.analyze_macros():
                keywords.setdefault(kind, []).append(str(keyword))
        except Exception:
            pass
        raptor = MacroRaptor(code)
        raptor.scan()

        evidence = []
        for kind in ("AutoExec", "Suspicious", "IOC"):
            if keywords.get(kind):
                evidence.append(f"{kind}: " + ", ".join(sorted(set(keywords[kind]))[:10]))
        if raptor.suspicious:
            what = []
            if raptor.write:
                what.append("schreibt Dateien")
            if raptor.execute:
                what.append("startet Programme")
            findings.append(finding(
                "critical", "office.macro-dropper",
                "Makro startet automatisch und " + " und ".join(what or ["führt Aktionen aus"]),
                "Das Dokument enthält ein Makro, das beim Öffnen von selbst losläuft und dabei "
                "auf das System zugreift. Genau so arbeiten Schadsoftware-Dokumente.",
                evidence,
            ))
        else:
            findings.append(finding(
                "high", "office.macro",
                "Dokument enthält Makros",
                "Makros sind Programme im Dokument. Nicht jedes Makro ist bösartig – "
                "aber Makros aus E-Mail-Anhängen niemals aktivieren, ohne den Absender "
                "auf anderem Weg gefragt zu haben.",
                evidence,
            ))
    except Exception as exc:
        findings.append(finding(
            "low", "office.macro-parse-error",
            "Makro-Analyse abgebrochen",
            f"Das Dokument ließ sich nicht vollständig auswerten ({type(exc).__name__}). "
            "Beschädigte Dokumente können ein Verschleierungsversuch sein.",
        ))
    finally:
        if parser is not None:
            try:
                parser.close()
            except Exception:
                pass
    return findings, extras


# --------------------------------------------------------------------------
# Office: OOXML container (docx/xlsx/pptx)
# --------------------------------------------------------------------------

_EXTERNAL_REL = re.compile(
    rb"<Relationship\b[^>]*?TargetMode\s*=\s*[\"']External[\"'][^>]*>", re.IGNORECASE | re.DOTALL)
_REL_TYPE = re.compile(rb"Type\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_REL_TARGET = re.compile(rb"Target\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
# Relationship types that make Office fetch and process remote content on open.
_REMOTE_LOAD_TYPES = ("attachedtemplate", "oleobject", "frame", "subdocument", "externallinkpath")
# Word field codes live in <w:instrText> runs (often split across several runs
# to dodge scanners) or in the instr attribute of <w:fldSimple>.
_INSTR_TEXT = re.compile(rb"<w:instrText[^>]*>([^<]*)</w:instrText>", re.IGNORECASE)
_FLD_SIMPLE = re.compile(rb"<w:fldSimple[^>]*\bw:instr\s*=\s*\"([^\"]*)\"", re.IGNORECASE)
_DDE = re.compile(r"\bDDE(AUTO)?\b.{0,200}", re.IGNORECASE | re.DOTALL)


def _find_dde(xml: bytes) -> str:
    """Return the DDE field instruction found in an OOXML part, or ''."""
    if b"<ddeLink" in xml or b":ddeLink" in xml:
        return "Excel-DDE-Verknüpfung (ddeLink)"
    codes = b"".join(_INSTR_TEXT.findall(xml)) + b" " + b" ".join(_FLD_SIMPLE.findall(xml))
    if not codes.strip():
        return ""
    import html

    match = _DDE.search(html.unescape(codes.decode("utf-8", "replace")))
    return " ".join(match.group(0).split())[:200] if match else ""


def analyze_ooxml(data: bytes, name: str) -> tuple[list[dict], dict]:
    findings, extras = _macro_findings(data, name)
    children: list[tuple[str, bytes]] = []
    links: list[dict] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for info in zf.infolist()[:3000]:
                lower = info.filename.lower()
                if info.file_size > MAX_MEMBER_BYTES:
                    continue
                if lower.endswith(".rels"):
                    xml = zf.read(info)
                    for rel in _EXTERNAL_REL.findall(xml):
                        rel_type = (_REL_TYPE.search(rel) or [b"", b""])[1].decode("utf-8", "replace")
                        target = (_REL_TARGET.search(rel) or [b"", b""])[1].decode("utf-8", "replace")
                        if any(rel_type.lower().endswith(t) for t in _REMOTE_LOAD_TYPES):
                            findings.append(finding(
                                "high", "office.remote-load",
                                "Dokument lädt beim Öffnen Inhalte aus dem Internet nach",
                                "Über eine externe Vorlage oder ein externes Objekt kann nachträglich "
                                "Schadcode geladen werden („Template Injection“) – das Dokument "
                                "selbst wirkt dabei sauber.",
                                [f"{rel_type.rsplit('/', 1)[-1]}: {target}"],
                            ))
                        elif target.lower().startswith(("http://", "https://", "ftp://")):
                            links.append({"url": target, "text": ""})
                elif lower.endswith(".xml") and lower.startswith(("word/", "xl/externallinks/")):
                    dde = _find_dde(zf.read(info))
                    if dde:
                        findings.append(finding(
                            "high", "office.dde",
                            "Dokument enthält einen DDE-Befehl",
                            "Über DDE kann ein Dokument ganz ohne Makros Programme starten.",
                            [dde],
                        ))
                elif "/embeddings/" in lower and len(children) < MAX_EMBEDDED and info.file_size:
                    children.append((info.filename.rsplit("/", 1)[-1], zf.read(info)))
    except (zipfile.BadZipFile, RuntimeError, zlib.error, OSError, ValueError) as exc:
        findings.append(finding(
            "low", "office.container-error", "Office-Datei ist beschädigt oder ungewöhnlich aufgebaut",
            type(exc).__name__))
    if children:
        extras["children"] = children
    if links:
        extras["links"] = links
    return findings, extras


# --------------------------------------------------------------------------
# Office: legacy OLE (doc/xls/ppt)
# --------------------------------------------------------------------------

def analyze_ole(data: bytes, name: str) -> tuple[list[dict], dict]:
    findings, extras = _macro_findings(data, name)
    try:
        import olefile

        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            names = {"/".join(parts).lower() for parts in ole.listdir()}
        if "encryptedpackage" in names or "encryptioninfo" in names:
            findings.append(finding(
                "medium", "office.encrypted",
                "Passwortgeschütztes Dokument – Inhalt nicht prüfbar",
                "Verschlüsselte Dokumente können von keinem Scanner durchleuchtet werden. "
                "Steht das Passwort in der E-Mail, ist das ein bekanntes Umgehungsmuster.",
            ))
        if any("ole10native" in n for n in names):
            findings.append(finding(
                "medium", "office.embedded-package", "Dokument enthält ein eingebettetes Dateiobjekt",
                "Ein Doppelklick auf das Objekt im Dokument würde die eingebettete Datei öffnen.",
            ))
    except Exception:
        pass
    return findings, extras


# --------------------------------------------------------------------------
# RTF
# --------------------------------------------------------------------------

_RISKY_OBJECT_NAME = re.compile(
    r"(?i)\.(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|jar|dll|sct|msi|cpl)$")


def analyze_rtf(data: bytes, name: str) -> tuple[list[dict], dict]:
    findings: list[dict] = []
    extras: dict = {}
    try:
        from oletools.rtfobj import RtfObjParser
    except ImportError:
        return findings, extras
    try:
        parser = RtfObjParser(data)
        parser.parse()
    except Exception as exc:
        return [finding("low", "rtf.parse-error", "RTF-Dokument ließ sich nicht auswerten",
                        type(exc).__name__)], extras
    children = []
    for obj in parser.objects:
        if not getattr(obj, "is_ole", False):
            continue
        class_name = getattr(obj, "class_name", b"") or b""
        if isinstance(class_name, bytes):
            class_name = class_name.decode("latin-1", "replace")
        clsid_desc = getattr(obj, "clsid_desc", "") or ""
        if "equation" in class_name.lower() or "CVE-" in clsid_desc:
            findings.append(finding(
                "critical", "rtf.exploit-object",
                "RTF enthält ein Objekt, das für bekannte Office-Sicherheitslücken genutzt wird",
                "Der eingebettete Objekttyp (z. B. Formel-Editor) wird fast ausschließlich "
                "für Angriffe verwendet.",
                [f"Klasse: {class_name}", clsid_desc],
            ))
        elif getattr(obj, "is_package", False):
            filename = str(getattr(obj, "filename", "") or "objekt.bin")
            severity = "critical" if _RISKY_OBJECT_NAME.search(filename) else "medium"
            findings.append(finding(
                severity, "rtf.package",
                "RTF enthält eine eingebettete Datei" + (" (ausführbar)" if severity == "critical" else ""),
                "", [filename],
            ))
            payload = getattr(obj, "olepkgdata", None)
            if payload and len(children) < MAX_EMBEDDED:
                children.append((filename.replace("\\", "/").rsplit("/", 1)[-1], bytes(payload)))
        else:
            findings.append(finding(
                "medium", "rtf.ole-object", "RTF enthält ein eingebettetes OLE-Objekt", "",
                [f"Klasse: {class_name}"],
            ))
    if children:
        extras["children"] = children
    return findings, extras


# --------------------------------------------------------------------------
# PDF
# --------------------------------------------------------------------------

_PDF_NAMES = (
    "JS", "JavaScript", "OpenAction", "AA", "Launch", "EmbeddedFile", "RichMedia", "XFA",
    "AcroForm", "Encrypt", "SubmitForm", "GoToR", "GoToE", "ImportData", "URI",
)
_PDF_NAME_TOKEN = re.compile(rb"/([A-Za-z0-9#]{1,40})")
_PDF_STREAM = re.compile(rb"stream\r?\n(.*?)\r?\n?endstream", re.DOTALL)
_PDF_URI = re.compile(rb"/URI\s*\(((?:\\.|[^\\)]){1,2000})\)")
_PDF_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_MAX_INFLATE = 20_000_000
_MAX_INFLATE_TOTAL = 80_000_000


def _pdf_layers(data: bytes):
    """Yield the raw file plus every Flate stream we can inflate (object streams
    hide their contents from a plain keyword search)."""
    yield data
    total = 0
    for match in _PDF_STREAM.finditer(data):
        blob = match.group(1)
        if len(blob) < 8:
            continue
        try:
            inflater = zlib.decompressobj()
            inflated = inflater.decompress(blob, _MAX_INFLATE)
        except zlib.error:
            continue
        total += len(inflated)
        if total > _MAX_INFLATE_TOTAL:
            return
        yield inflated


def analyze_pdf(data: bytes, name: str) -> tuple[list[dict], dict]:
    counts = dict.fromkeys(_PDF_NAMES, 0)
    obfuscated: set[str] = set()
    uris: list[str] = []
    wanted = {n.encode() for n in _PDF_NAMES}

    for layer in _pdf_layers(data):
        for token in _PDF_NAME_TOKEN.findall(layer):
            decoded = _PDF_HEX_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), token) if b"#" in token else token
            if decoded in wanted:
                counts[decoded.decode()] += 1
                if decoded != token:
                    obfuscated.add(token.decode("latin-1"))
        if len(uris) < 200:
            for raw in _PDF_URI.findall(layer):
                uris.append(re.sub(rb"\\(.)", rb"\1", raw).decode("latin-1", "replace"))

    findings: list[dict] = []
    has_js = counts["JS"] or counts["JavaScript"]
    auto = counts["OpenAction"] or counts["AA"]
    if obfuscated:
        findings.append(finding(
            "high", "pdf.obfuscated",
            "PDF verschleiert aktive Elemente",
            "Schlüsselwörter für aktive Inhalte sind absichtlich kodiert geschrieben, "
            "um Scanner zu täuschen. Normale Programme erzeugen so etwas nicht.",
            sorted(obfuscated)[:6],
        ))
    if has_js and auto:
        findings.append(finding(
            "high", "pdf.auto-javascript",
            "PDF führt beim Öffnen automatisch JavaScript aus",
            "JavaScript, das ohne Zutun startet, ist das übliche Vehikel für Angriffe auf PDF-Betrachter.",
        ))
    elif has_js:
        findings.append(finding(
            "medium", "pdf.javascript", "PDF enthält JavaScript",
            "Kommt bei ausfüllbaren Formularen vor, kann aber missbraucht werden.",
        ))
    if counts["Launch"]:
        findings.append(finding(
            "high", "pdf.launch", "PDF kann externe Programme starten (Launch-Aktion)",
            "Das Dokument enthält eine Anweisung, ein Programm oder eine Datei auszuführen.",
        ))
    if counts["EmbeddedFile"]:
        findings.append(finding(
            "medium", "pdf.embedded-file", "PDF enthält eingebettete Dateien",
            "Im PDF steckt mindestens eine weitere Datei (Anhang im Anhang).",
        ))
    if counts["GoToR"] or counts["GoToE"] or counts["SubmitForm"] or counts["ImportData"]:
        findings.append(finding(
            "medium", "pdf.remote-action", "PDF kann Daten senden oder externe Dokumente öffnen", "",
            [k for k in ("GoToR", "GoToE", "SubmitForm", "ImportData") if counts[k]],
        ))
    if counts["RichMedia"] or counts["XFA"]:
        findings.append(finding(
            "low", "pdf.rich-content", "PDF enthält Multimedia- oder XFA-Formularinhalte", "",
        ))
    if counts["Encrypt"]:
        findings.append(finding(
            "low", "pdf.encrypted", "PDF ist verschlüsselt bzw. zugriffsbeschränkt",
            "Der Inhalt lässt sich dann nur eingeschränkt prüfen.",
        ))
    extras = {"links": [{"url": u, "text": ""} for u in dict.fromkeys(uris)]} if uris else {}
    return findings, extras
