"""Parse .eml (RFC 5322) and Outlook .msg into one neutral structure.

Nothing here judges anything; it only takes the message apart:

    ParsedMail(headers, raw_headers, text, html, parts=[MailPart, ...])
"""

from __future__ import annotations

import email
import email.policy
import io
import re
from dataclasses import dataclass, field
from email.message import EmailMessage

MAX_BODY_CHARS = 400_000
MAX_RAW_HEADER_CHARS = 64_000
_EXT_FOR_TYPE = {
    "image/jpeg": ".jpg", "image/png": ".png", "image/gif": ".gif", "image/webp": ".webp",
    "application/pdf": ".pdf", "text/calendar": ".ics", "text/plain": ".txt", "text/html": ".html",
}


@dataclass
class MailPart:
    name: str
    data: bytes
    content_type: str = "application/octet-stream"
    content_id: str = ""
    inline: bool = False


@dataclass
class ParsedMail:
    headers: dict = field(default_factory=dict)
    raw_headers: str = ""
    text: str = ""
    html: str = ""
    parts: list[MailPart] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _header(msg, name: str) -> str:
    try:
        value = msg.get(name)
    except Exception:
        value = None
    return " ".join(str(value).split())[:2000] if value is not None else ""


def _headers_from_message(msg) -> dict:
    try:
        received = [" ".join(str(v).split())[:1000] for v in (msg.get_all("Received") or [])][:40]
    except Exception:
        received = []
    try:
        auth = [" ".join(str(v).split())[:2000] for v in (msg.get_all("Authentication-Results") or [])][:10]
    except Exception:
        auth = []
    return {
        "from": _header(msg, "From"),
        "to": _header(msg, "To"),
        "cc": _header(msg, "Cc"),
        "subject": _header(msg, "Subject"),
        "date": _header(msg, "Date"),
        "reply_to": _header(msg, "Reply-To"),
        "return_path": _header(msg, "Return-Path"),
        "sender": _header(msg, "Sender"),
        "message_id": _header(msg, "Message-ID"),
        "mailer": _header(msg, "X-Mailer") or _header(msg, "User-Agent"),
        "received": received,
        "authentication_results": auth,
    }


def _decode_text(part: EmailMessage) -> str:
    try:
        content = part.get_content()
        if isinstance(content, bytes):
            content = content.decode("utf-8", "replace")
        return str(content)
    except Exception:
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", "replace")


def parse_eml(data: bytes) -> ParsedMail:
    # Lenient readers skip blank lines before the headers; a strict parser
    # would take everything after them for body text and find no attachments.
    data = data.lstrip(b"\r\n\t ")
    if data.startswith(b"From "):  # mbox separator
        data = data.split(b"\n", 1)[-1]
    msg = email.message_from_bytes(data, policy=email.policy.default)
    mail = ParsedMail(headers=_headers_from_message(msg))
    header_end = re.search(rb"\r?\n\r?\n", data)
    raw = data[: header_end.start()] if header_end else data
    mail.raw_headers = raw[:MAX_RAW_HEADER_CHARS].decode("utf-8", "replace")

    counter = 0

    def walk(part: EmailMessage) -> None:
        nonlocal counter
        ctype = part.get_content_type()
        if ctype == "message/rfc822":
            # A forwarded/attached message: hand it on whole, it is analysed
            # recursively as its own e-mail.
            inner = part.get_payload()
            try:
                blob = inner[0].as_bytes() if isinstance(inner, list) and inner else b""
            except Exception:
                blob = b""
            counter += 1
            name = part.get_filename() or f"weitergeleitete-nachricht-{counter}.eml"
            if not name.lower().endswith(".eml"):
                name += ".eml"
            mail.parts.append(MailPart(name=name, data=blob, content_type=ctype))
            return
        if part.is_multipart():
            for sub in part.iter_parts():
                walk(sub)
            return

        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if ctype in ("text/plain", "text/html") and disposition != "attachment" and not filename:
            body = _decode_text(part)
            if ctype == "text/plain" and not mail.text:
                mail.text = body[:MAX_BODY_CHARS]
                return
            if ctype == "text/html" and not mail.html:
                mail.html = body[:MAX_BODY_CHARS]
                return
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        if isinstance(payload, str):
            payload = payload.encode("utf-8", "replace")
        counter += 1
        mail.parts.append(MailPart(
            name=filename or f"teil-{counter}{_EXT_FOR_TYPE.get(ctype, '')}",
            data=payload,
            content_type=ctype,
            content_id=(part.get("Content-ID") or "").strip().strip("<>"),
            inline=disposition == "inline",
        ))

    try:
        walk(msg)
    except Exception as exc:  # malformed MIME must not abort the analysis
        mail.notes.append(f"MIME-Struktur fehlerhaft: {type(exc).__name__}")
    if msg.defects:
        mail.notes.append("Nachricht verletzt das E-Mail-Format: " + ", ".join(
            sorted({type(d).__name__ for d in msg.defects})[:5]))
    return mail


# --------------------------------------------------------------------------
# Outlook .msg (OLE compound file, MS-OXMSG)
# --------------------------------------------------------------------------

_PROP_SUBJECT = "0037"
_PROP_SENDER_NAME = "0C1A"
_PROP_SENDER_EMAIL = "0C1F"
_PROP_SENDER_SMTP = "5D01"
_PROP_DISPLAY_TO = "0E04"
_PROP_DISPLAY_CC = "0E03"
_PROP_BODY = "1000"
_PROP_HTML = "1013"
_PROP_HEADERS = "007D"
_PROP_ATT_DATA = "3701"
_PROP_ATT_LONG_NAME = "3707"
_PROP_ATT_SHORT_NAME = "3704"
_PROP_ATT_MIME = "370E"
_PROP_ATT_CID = "3712"


def parse_msg(data: bytes) -> ParsedMail:
    import olefile

    mail = ParsedMail()
    with olefile.OleFileIO(io.BytesIO(data)) as ole:
        entries = ole.listdir(streams=True, storages=True)

        def read(prefix: list[str], prop: str, limit: int = 60_000_000):
            """Return str for string properties, bytes for binary ones."""
            for suffix, decode in (("001F", "utf-16-le"), ("001E", "cp1252"), ("0102", None)):
                path = prefix + [f"__substg1.0_{prop}{suffix}"]
                if ole.exists(path) and ole.get_type(path) == olefile.STGTY_STREAM:
                    raw = ole.openstream(path).read(limit)
                    return raw.decode(decode, "replace").rstrip("\x00") if decode else raw
            return None

        def text(prefix: list[str], prop: str) -> str:
            value = read(prefix, prop)
            if isinstance(value, bytes):
                value = value.decode("utf-8", "replace")
            return value or ""

        transport = text([], _PROP_HEADERS)
        if transport.strip():
            # Real internet headers survive in the .msg – by far the best source.
            parsed = email.message_from_string(transport, policy=email.policy.default)
            mail.headers = _headers_from_message(parsed)
            mail.raw_headers = transport[:MAX_RAW_HEADER_CHARS]
        else:
            sender = text([], _PROP_SENDER_SMTP) or text([], _PROP_SENDER_EMAIL)
            name = text([], _PROP_SENDER_NAME)
            mail.headers = _headers_from_message(email.message_from_string(""))
            mail.headers["from"] = f"{name} <{sender}>" if sender and "@" in sender else name
            mail.headers["to"] = text([], _PROP_DISPLAY_TO)
            mail.headers["cc"] = text([], _PROP_DISPLAY_CC)
            mail.notes.append(
                "Die .msg-Datei enthält keine Internet-Kopfzeilen (z. B. interne oder "
                "selbst gesendete Nachricht) – Absenderprüfungen sind nicht möglich.")
        mail.headers["subject"] = mail.headers.get("subject") or text([], _PROP_SUBJECT)

        mail.text = text([], _PROP_BODY)[:MAX_BODY_CHARS]
        html = read([], _PROP_HTML)
        if isinstance(html, bytes):
            html = html.decode("utf-8", "replace")
        mail.html = (html or "")[:MAX_BODY_CHARS]

        storages = sorted({e[0] for e in entries if e[0].lower().startswith("__attach_version1.0_")})
        for index, storage in enumerate(storages, 1):
            blob = read([storage], _PROP_ATT_DATA)
            name = text([storage], _PROP_ATT_LONG_NAME) or text([storage], _PROP_ATT_SHORT_NAME)
            if blob is None:
                if ole.exists([storage, f"__substg1.0_{_PROP_ATT_DATA}000D"]):
                    mail.notes.append(
                        f"Eingebettete Outlook-Nachricht „{name or index}“ wurde nicht entpackt.")
                continue
            if isinstance(blob, str):
                blob = blob.encode("utf-8", "replace")
            cid = text([storage], _PROP_ATT_CID)
            mail.parts.append(MailPart(
                name=name or f"anhang-{index}",
                data=blob,
                content_type=text([storage], _PROP_ATT_MIME) or "application/octet-stream",
                content_id=cid.strip("<>"),
                inline=bool(cid),
            ))
    return mail
