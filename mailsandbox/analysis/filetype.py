"""Identify what a file really is (by content) and compare that with its name.

The mismatch between the two is one of the strongest cheap signals for
malicious attachments ("Rechnung.pdf" that is really a Windows program).
"""

from __future__ import annotations

import io
import re
import unicodedata
import zipfile
from dataclasses import asdict, dataclass

from ..findings import finding


@dataclass(frozen=True)
class FileType:
    kind: str
    label: str
    mime: str

    def as_dict(self) -> dict:
        return asdict(self)


def _ft(kind: str, label: str, mime: str = "application/octet-stream") -> FileType:
    return FileType(kind, label, mime)


_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_ONENOTE_MAGIC = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")
_LNK_MAGIC = bytes.fromhex("4c00000001140200")

_HEADER_LINE = re.compile(rb"^([!-9;-~]{1,70})[ \t]*:")
# Headers that only make sense in an e-mail. Which header comes first is up to
# the sender, so the whole header block is looked at, not just its first line.
_MAIL_FIELDS = {
    b"received", b"from", b"to", b"cc", b"subject", b"date", b"message-id", b"mime-version",
    b"return-path", b"delivered-to", b"reply-to", b"sender", b"dkim-signature",
    b"authentication-results", b"arc-seal", b"arc-message-signature",
    b"arc-authentication-results", b"received-spf", b"content-type", b"x-mailer",
}
_HTML_HINT = re.compile(
    rb"<\s*(!doctype\s+html|html|head|body|script|iframe|meta|form|div|table|a|p|img|span|style|"
    rb"link|object|embed|input|button|center|font|h[1-6]|br|ul|svg)(?=[\s>/])", re.IGNORECASE)


def looks_like_mail(data: bytes) -> bool:
    """True if the data starts with an RFC 5322 header block."""
    head = data[:65536].lstrip(b"\r\n\t ")
    if head.startswith(b"From "):  # mbox separator line
        head = head.split(b"\n", 1)[-1]
    block = re.split(rb"\r?\n\r?\n", head, maxsplit=1)[0]
    fields: set[bytes] = set()
    lines = 0
    for line in block.split(b"\n")[:400]:
        if line[:1] in (b" ", b"\t"):  # folded continuation
            continue
        match = _HEADER_LINE.match(line)
        if not match:
            return False
        lines += 1
        fields.add(match.group(1).lower())
    return lines >= 3 and len(fields & _MAIL_FIELDS) >= 2


def looks_like_html(data: bytes) -> bool:
    return bool(_HTML_HINT.search(data[:262144]))


def _sniff_ole(data: bytes) -> FileType:
    try:
        import olefile

        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            names = {"/".join(parts).lower() for parts in ole.listdir()}
    except Exception:
        return _ft("ole", "OLE-Verbunddokument (beschädigt?)")
    if "__properties_version1.0" in names:
        return _ft("msg", "Outlook-Nachricht (.msg)", "application/vnd.ms-outlook")
    if "worddocument" in names:
        return _ft("doc", "Word-Dokument (altes Format)", "application/msword")
    if "workbook" in names or "book" in names:
        return _ft("xls", "Excel-Arbeitsmappe (altes Format)", "application/vnd.ms-excel")
    if "powerpoint document" in names:
        return _ft("ppt", "PowerPoint-Präsentation (altes Format)", "application/vnd.ms-powerpoint")
    if any(n.startswith("\x05summaryinformation") for n in names) and any(
        "!" in n or n.startswith("\u4840") for n in names
    ):
        return _ft("msi", "Windows-Installer-Paket (MSI)")
    return _ft("ole", "OLE-Verbunddokument")


def _sniff_zip(data: bytes) -> FileType:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()[:5000]
    except Exception:
        return _ft("zip", "ZIP-Archiv (beschädigt?)", "application/zip")
    lowered = [n.lower() for n in names]
    if "[content_types].xml" in lowered:
        if any(n.startswith("word/") for n in lowered):
            return _ft("docx", "Word-Dokument (OOXML)")
        if any(n.startswith("xl/") for n in lowered):
            return _ft("xlsx", "Excel-Arbeitsmappe (OOXML)")
        if any(n.startswith("ppt/") for n in lowered):
            return _ft("pptx", "PowerPoint-Präsentation (OOXML)")
        return _ft("ooxml", "Office-Dokument (OOXML)")
    if "androidmanifest.xml" in lowered:
        return _ft("apk", "Android-App (APK)")
    if "meta-inf/manifest.mf" in lowered:
        return _ft("jar", "Java-Archiv (JAR)")
    if "mimetype" in lowered and any(n.startswith("meta-inf/") for n in lowered):
        return _ft("odf", "OpenDocument-Datei")
    return _ft("zip", "ZIP-Archiv", "application/zip")


def _decode_head(data: bytes) -> bytes:
    """Normalise UTF-16/BOM text so the textual checks see plain ASCII."""
    head = data[:8192]
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return head.decode("utf-16", "ignore").encode("utf-8", "ignore")
        except Exception:
            return head
    if head.startswith(b"\xef\xbb\xbf"):
        return head[3:]
    return head


def _looks_textual(head: bytes) -> bool:
    if not head:
        return False
    if b"\x00" in head:
        return False
    control = sum(1 for b in head if b < 9 or 13 < b < 32)
    return control / len(head) < 0.02


def sniff(data: bytes) -> FileType:
    """Classify by content only – the file name is never trusted here."""
    head = data[:16]
    if not data:
        return _ft("empty", "Leere Datei")
    if head.startswith(b"MZ"):
        return _ft("pe", "Windows-Programm (EXE/DLL)", "application/vnd.microsoft.portable-executable")
    if head.startswith(b"\x7fELF"):
        return _ft("elf", "Linux-Programm (ELF)")
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return _ft("macho", "macOS-Programm (Mach-O)")
    if head[:4] == b"\xca\xfe\xba\xbe":
        return _ft("javaclass", "Java-Klasse oder macOS-Programm")
    if head.startswith(b"%PDF-"):
        return _ft("pdf", "PDF-Dokument", "application/pdf")
    if head.startswith(b"{\\rt"):
        return _ft("rtf", "RTF-Dokument", "application/rtf")
    if head.startswith(_OLE_MAGIC):
        return _sniff_ole(data)
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return _sniff_zip(data)
    if head.startswith(b"Rar!\x1a\x07"):
        return _ft("rar", "RAR-Archiv")
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return _ft("7z", "7-Zip-Archiv")
    if head.startswith(b"\x1f\x8b"):
        return _ft("gzip", "gzip-komprimierte Datei", "application/gzip")
    if head.startswith(b"BZh"):
        return _ft("bzip2", "bzip2-komprimierte Datei")
    if head.startswith(b"\xfd7zXZ\x00"):
        return _ft("xz", "xz-komprimierte Datei")
    if head.startswith(b"MSCF"):
        return _ft("cab", "Windows-Cabinet-Archiv")
    if head.startswith(_LNK_MAGIC):
        return _ft("lnk", "Windows-Verknüpfung (LNK)")
    if head.startswith(_ONENOTE_MAGIC):
        return _ft("onenote", "OneNote-Dokument")
    if head.startswith(b"ITSF"):
        return _ft("chm", "Kompilierte Windows-Hilfe (CHM)")
    if len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        return _ft("iso", "Datenträger-Abbild (ISO)")
    if head.startswith((b"conectix", b"vhdxfile")):
        return _ft("vhd", "Virtuelle Festplatte (VHD)")
    if len(data) > 262 and data[257:262] == b"ustar":
        return _ft("tar", "TAR-Archiv")
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return _ft("png", "PNG-Bild", "image/png")
    if head.startswith(b"\xff\xd8\xff"):
        return _ft("jpeg", "JPEG-Bild", "image/jpeg")
    if head.startswith((b"GIF87a", b"GIF89a")):
        return _ft("gif", "GIF-Bild", "image/gif")
    if head.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return _ft("webp", "WebP-Bild", "image/webp")
    if head.startswith((b"II*\x00", b"MM\x00*")):
        return _ft("tiff", "TIFF-Bild", "image/tiff")
    if head.startswith(b"BM") and len(data) > 26:
        return _ft("bmp", "BMP-Bild", "image/bmp")

    text = _decode_head(data)
    if looks_like_mail(text):
        return _ft("eml", "E-Mail (.eml)", "message/rfc822")
    if b"%PDF-" in data[:1024]:
        # PDF readers accept leading junk before the header.
        return _ft("pdf", "PDF-Dokument", "application/pdf")
    if not _looks_textual(text):
        return _ft("data", "Unbekannte Binärdaten")
    stripped = text.lstrip()
    lowered = stripped[:2048].lower()
    if b"<svg" in lowered:
        return _ft("svg", "SVG-Grafik", "image/svg+xml")
    if lowered.startswith(b"<?xml") and b"<html" not in lowered:
        return _ft("xml", "XML-Dokument", "text/xml")
    if lowered.startswith((b"<!doctype html", b"<html")) or looks_like_html(
            data if not data.startswith((b"\xff\xfe", b"\xfe\xff")) else text):
        return _ft("html", "HTML-Dokument", "text/html")
    if stripped.startswith(b"#!"):
        return _ft("script", "Skript")
    return _ft("text", "Textdatei", "text/plain")


# --------------------------------------------------------------------------
# File-name checks
# --------------------------------------------------------------------------

# Extensions that Windows/macOS execute or interpret on double-click.
EXECUTABLE_EXT = {
    "exe", "scr", "com", "pif", "cpl", "dll", "sys", "msi", "msp", "mst", "bat", "cmd",
    "ps1", "psm1", "psd1", "vbs", "vbe", "vb", "js", "jse", "wsf", "wsh", "wsc", "sct",
    "hta", "jar", "jnlp", "lnk", "url", "scf", "reg", "inf", "chm", "hlp", "gadget",
    "application", "appref-ms", "appx", "msix", "appinstaller", "xll", "wll", "ppa", "ppam",
    "xlam", "docm", "dotm", "xlsm", "xltm", "pptm", "potm", "ppsm", "sldm", "msc", "cab",
    "command", "app", "dmg", "pkg", "sh", "py", "pyz", "rb", "pl", "php", "apk", "deb", "rpm",
    "iqy", "slk", "settingcontent-ms", "library-ms", "search-ms", "diagcab", "one",
}
# Subset that is a document format (macro-enabled) rather than a program:
# handled by the Office analysis instead of the blunt "executable" warning.
_MACRO_DOC_EXT = {"docm", "dotm", "xlsm", "xltm", "pptm", "potm", "ppsm", "sldm", "xlam", "ppam", "ppa", "one"}
# Disk-image containers used to smuggle files past Windows' download marking.
CONTAINER_EXT = {"iso", "img", "vhd", "vhdx"}

# What content kinds are legitimate for a given extension.
_EXPECTED = {
    "pdf": {"pdf"},
    "doc": {"doc", "ole", "docx", "rtf"}, "dot": {"doc", "ole"},
    "docx": {"docx"}, "docm": {"docx"}, "dotx": {"docx"}, "dotm": {"docx"},
    "xls": {"xls", "ole", "xlsx"}, "xlt": {"xls", "ole"},
    "xlsx": {"xlsx"}, "xlsm": {"xlsx"}, "xlsb": {"xlsx"},
    "ppt": {"ppt", "ole"}, "pps": {"ppt", "ole"},
    "pptx": {"pptx"}, "pptm": {"pptx"}, "ppsx": {"pptx"},
    "rtf": {"rtf"},
    "odt": {"odf"}, "ods": {"odf"}, "odp": {"odf"},
    "jpg": {"jpeg"}, "jpeg": {"jpeg"}, "png": {"png"}, "gif": {"gif"}, "bmp": {"bmp"},
    "webp": {"webp"}, "tif": {"tiff"}, "tiff": {"tiff"}, "svg": {"svg", "xml"},
    "zip": {"zip"}, "rar": {"rar"}, "7z": {"7z"}, "gz": {"gzip"}, "tgz": {"gzip"},
    "tar": {"tar"}, "bz2": {"bzip2"}, "xz": {"xz"},
    "txt": {"text", "empty"}, "csv": {"text", "empty"}, "log": {"text", "empty"},
    "ics": {"text"}, "vcf": {"text"}, "json": {"text"},
    "xml": {"xml", "text"}, "htm": {"html", "text", "xml"}, "html": {"html", "text", "xml"},
    "eml": {"eml", "text"}, "msg": {"msg"},
}
# Content kinds that run code when opened.
_ACTIVE_KINDS = {"pe", "elf", "macho", "javaclass", "lnk", "msi", "chm", "jar", "apk", "script"}

_BIDI_CONTROLS = {"\u202a", "\u202b", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u200f", "\u200e"}


def extension(name: str) -> str:
    name = name.strip().rstrip(".").lower()
    if "." not in name:
        return ""
    return name.rsplit(".", 1)[1].strip()


def name_findings(name: str, ftype: FileType) -> list[dict]:
    """Checks that compare the claimed name with the real content."""
    out: list[dict] = []
    ext = extension(name)
    kind = ftype.kind

    if any(ch in _BIDI_CONTROLS for ch in name):
        out.append(finding(
            "critical", "name.bidi",
            "Dateiname enthält unsichtbare Richtungs-Steuerzeichen",
            "Mit solchen Zeichen wird die Leserichtung umgedreht und so die echte Dateiendung "
            "optisch versteckt (aus „…fdp.exe“ wird scheinbar „…exe.pdf“). "
            "Das kommt praktisch nur bei Angriffen vor.",
            [repr(name)],
        ))
    elif any(unicodedata.category(ch) == "Cc" for ch in name):
        out.append(finding(
            "medium", "name.control", "Dateiname enthält Steuerzeichen", "", [repr(name)],
        ))

    parts = [p.strip() for p in name.lower().rstrip(". ").split(".")]
    if len(parts) >= 3 and parts[-1] in EXECUTABLE_EXT - _MACRO_DOC_EXT and parts[-2] in _EXPECTED:
        out.append(finding(
            "critical", "name.double-extension",
            "Doppelte Dateiendung tarnt eine ausführbare Datei",
            f"Die Datei gibt sich als „.{parts[-2]}“ aus, ist laut Endung aber „.{parts[-1]}“. "
            "Windows blendet die letzte Endung oft aus.",
            [name],
        ))
    if re.search(r"\s{6,}\.\w{1,12}$", name):
        out.append(finding(
            "high", "name.padded",
            "Dateiendung durch viele Leerzeichen weggeschoben",
            "Die echte Endung steht weit rechts, damit sie in der Anzeige abgeschnitten wird.",
            [name],
        ))

    expected = _EXPECTED.get(ext)
    mismatch = expected is not None and kind not in expected
    if mismatch and kind in _ACTIVE_KINDS:
        out.append(finding(
            "critical", "type.disguised-executable",
            "Getarnte ausführbare Datei",
            f"Die Endung „.{ext}“ täuscht ein harmloses Format vor, der Inhalt ist aber: {ftype.label}.",
            [name],
        ))
    elif mismatch and kind == "html" and ext not in ("htm", "html"):
        out.append(finding(
            "high", "type.disguised-html",
            "HTML-Seite mit irreführender Dateiendung",
            f"Die Datei endet auf „.{ext}“, enthält aber eine HTML-Seite – typisch für gefälschte Anmeldeseiten.",
            [name],
        ))
    elif mismatch:
        out.append(finding(
            "medium", "type.mismatch",
            "Dateiendung passt nicht zum Inhalt",
            f"Endung „.{ext}“, tatsächlicher Inhalt: {ftype.label}.",
            [name],
        ))

    if not mismatch:
        if kind in _ACTIVE_KINDS or ext in EXECUTABLE_EXT - _MACRO_DOC_EXT:
            out.append(finding(
                "high", "type.executable",
                "Ausführbare Datei bzw. Skript als Anhang",
                f"„{name}“ ({ftype.label}) würde beim Öffnen Code ausführen. "
                "Seriöse Absender verschicken so etwas praktisch nie per E-Mail.",
                [name],
            ))
        elif kind == "onenote" or ext == "one":
            out.append(finding(
                "high", "type.onenote",
                "OneNote-Dokument als Anhang",
                "OneNote-Dateien können beliebige Dateien und Skripte hinter einem Bild oder "
                "einer Schaltfläche verstecken und werden deshalb gezielt für Angriffe verschickt.",
                [name],
            ))
        elif kind in ("iso", "vhd") or ext in CONTAINER_EXT:
            out.append(finding(
                "high", "type.disk-image",
                "Datenträger-Abbild als Anhang",
                "ISO/IMG/VHD-Abbilder werden verschickt, um Schadprogramme an "
                "Schutzmechanismen von Windows vorbeizuschleusen.",
                [name],
            ))
    return out
