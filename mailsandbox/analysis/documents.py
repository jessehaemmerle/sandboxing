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

_REL_TYPE = re.compile(rb"\bType\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_REL_TARGET = re.compile(rb"\bTarget\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)
_REL_EXTERNAL = re.compile(rb"\bTargetMode\s*=\s*[\"']External[\"']", re.IGNORECASE)
_INSTR_ATTR = re.compile(rb"\binstr\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE)
# Relationship types that make Office fetch and process remote content on open.
_REMOTE_LOAD_TYPES = ("attachedtemplate", "oleobject", "frame", "subdocument", "externallinkpath")
_DDE = re.compile(r"\bDDE(AUTO)?\b.{0,200}", re.IGNORECASE | re.DOTALL)
_MAX_TAG = 16_384


def _iter_elements(xml: bytes, local_name: bytes):
    """Yield (start tag, text up to the next tag) for elements with this local
    name, whatever namespace prefix they use. Plain `find` calls keep this
    linear in the input size – hostile XML must not be able to stall us."""
    pos = 0
    while True:
        hit = xml.find(local_name, pos)
        if hit == -1:
            return
        pos = hit + len(local_name)
        lt = xml.rfind(b"<", max(0, hit - 64), hit)
        if lt == -1 or xml[lt + 1:lt + 2] == b"/":
            continue
        prefix = xml[lt + 1:hit]
        if prefix and not (prefix.endswith(b":") and prefix[:-1].replace(b"_", b"").isalnum()):
            continue
        if xml[pos:pos + 1] not in (b" ", b">", b"/", b"\t", b"\r", b"\n"):
            continue
        gt = xml.find(b">", pos, lt + _MAX_TAG)
        if gt == -1:
            continue
        next_lt = xml.find(b"<", gt + 1, gt + 1 + _MAX_TAG)
        yield xml[lt:gt + 1], xml[gt + 1:next_lt if next_lt != -1 else gt + 1 + _MAX_TAG]
        pos = gt + 1


def _find_dde(xml: bytes) -> str:
    """Return the DDE field instruction found in an OOXML part, or ''.

    Word field codes live in instrText runs (often split across several runs
    to dodge scanners) or in the instr attribute of fldSimple.
    """
    if b"ddeLink" in xml:
        return "Excel-DDE-Verknüpfung (ddeLink)"
    if b"instr" not in xml:
        return ""
    import html

    codes = [text for _, text in _iter_elements(xml, b"instrText")]
    simple = []
    for tag, _ in _iter_elements(xml, b"fldSimple"):
        match = _INSTR_ATTR.search(tag)
        if match:
            simple.append(match.group(1) or match.group(2) or b"")
    joined = b"".join(codes) + b" " + b" ".join(simple)
    match = _DDE.search(html.unescape(joined.decode("utf-8", "replace")))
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
                    for rel, _ in _iter_elements(xml, b"Relationship"):
                        if not _REL_EXTERNAL.search(rel):
                            continue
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
_PDF_URI = re.compile(rb"/URI\s*\(((?:\\.|[^\\)]){1,2000})\)")
_PDF_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
_INFLATE_CHUNK = 4_000_000
_INFLATE_BUDGET = 400_000_000  # decompressed bytes looked at per PDF
_OVERLAP = 2_100               # longest token we search for, so none is cut in half


def _pdf_layers(data: bytes, state: dict):
    """Yield the raw file, then the content of every Flate stream in chunks.

    Object streams hide their contents from a plain keyword search, so they
    are inflated. Every "stream" keyword is tried on its own and zlib decides
    where the data ends – the file's own length fields and "endstream"
    markers are attacker-controlled and not relied upon. Chunks overlap
    slightly so a keyword on a chunk border is still seen. If the budget runs
    out, state["incomplete"] is set and the caller must report that.
    """
    yield data
    budget = _INFLATE_BUDGET
    size = len(data)
    pos = 0
    while True:
        start = data.find(b"stream", pos)
        if start == -1:
            return
        pos = start + 6
        if data[max(0, start - 3):start] == b"end":
            continue
        offset = pos
        if data[offset:offset + 2] == b"\r\n":
            offset += 2
        elif data[offset:offset + 1] in (b"\n", b"\r"):
            offset += 1
        # Cheap zlib-header test first: most "stream" hits are not Flate data.
        if offset + 2 > size or data[offset] & 0x0F != 8 or ((data[offset] << 8) | data[offset + 1]) % 31:
            continue
        inflater = zlib.decompressobj()
        carry = b""
        try:
            while offset < size and not inflater.eof:
                pending = data[offset:offset + 65536]
                offset += len(pending)
                while pending and not inflater.eof:
                    chunk = inflater.decompress(pending, _INFLATE_CHUNK)
                    pending = inflater.unconsumed_tail
                    if not chunk:
                        continue
                    budget -= len(chunk)
                    yield carry + chunk
                    carry = chunk[-_OVERLAP:]
                    if budget <= 0:
                        state["incomplete"] = True
                        return
        except zlib.error:
            continue
        if inflater.eof:
            pos = max(pos, offset - len(inflater.unused_data))


def analyze_pdf(data: bytes, name: str) -> tuple[list[dict], dict]:
    counts = dict.fromkeys(_PDF_NAMES, 0)
    obfuscated: set[str] = set()
    uris: list[str] = []
    wanted = {n.encode() for n in _PDF_NAMES}

    state: dict = {}
    for layer in _pdf_layers(data, state):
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
    if state.get("incomplete"):
        findings.append(finding(
            "medium", "pdf.too-large",
            "PDF enthält übergroße komprimierte Bereiche – nicht vollständig geprüft",
            "Das Dokument bläht sich beim Entpacken extrem auf. Der nicht gelesene Teil "
            "kann aktive Inhalte verbergen.",
        ))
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
