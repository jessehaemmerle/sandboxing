"""Sender-authenticity and content checks on a parsed e-mail."""

from __future__ import annotations

import re
from email.utils import getaddresses, parseaddr

from ..findings import finding
from .urls import registrable_domain

_ADDR_IN_TEXT = re.compile(r"[\w.+-]+@([\w-]+\.)+[a-z]{2,}", re.IGNORECASE)
_AUTH_RESULT = re.compile(r"\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[1].lower().strip(" >.") if "@" in address else ""


def parse_auth_results(values: list[str]) -> dict:
    """Read SPF/DKIM/DMARC from the top-most Authentication-Results header.

    Only the top-most one is used: it is the one added last, i.e. by the
    receiving mail server. Lower ones may have been forged by the sender.
    The header is read per RFC 8601 – "method=result" at the start of each
    ";"-separated part – because property values further right (such as
    smtp.mailfrom) contain text chosen by the sender.
    """
    result = {"spf": "", "dkim": "", "dmarc": ""}
    if not values:
        return result
    header = re.sub(r'"(?:\\.|[^"\\])*"', '""', values[0])   # quoted strings
    for _ in range(5):                                        # (nested) comments
        header = re.sub(r"\([^()]*\)", " ", header)
    for part in header.split(";")[1:]:
        match = _AUTH_RESULT.match(part)
        if match and not result[match.group(1).lower()]:
            result[match.group(1).lower()] = match.group(2).lower()
    return result


def header_findings(headers: dict) -> tuple[dict, list[dict]]:
    """Return (authentication summary, findings)."""
    findings: list[dict] = []
    raw_from = headers.get("from", "")
    display_name, from_addr = parseaddr(raw_from)
    auth = parse_auth_results(headers.get("authentication_results", []))

    if not raw_from:
        findings.append(finding("medium", "mail.no-from", "Nachricht hat keinen Absender (From)"))
    elif "@" not in from_addr:
        # The From line breaks the rules. Mail programs still show *something*,
        # typically the first address, while the mail really comes from the last.
        addresses = [m.group(0) for m in _ADDR_IN_TEXT.finditer(raw_from)]
        from_addr = addresses[-1] if addresses else ""
        display_name = raw_from[: raw_from.rfind(from_addr)] if from_addr else raw_from
        findings.append(finding(
            "medium", "mail.malformed-from",
            "Absenderzeile (From) ist regelwidrig aufgebaut",
            "Mailprogramme und Filter lesen eine solche Zeile unterschiedlich – "
            "ein Weg, einen falschen Absender anzuzeigen.",
            [raw_from[:200]],
        ))
    from_domain = _domain(from_addr)

    # "PayPal Service <billing@paypal.com> <x@evil.example>" style tricks.
    shown = _ADDR_IN_TEXT.search(display_name or "")
    if shown and from_domain and registrable_domain(_domain(shown.group(0))) != registrable_domain(from_domain):
        findings.append(finding(
            "high", "mail.display-name-spoof",
            "Anzeigename täuscht eine andere Absenderadresse vor",
            "Im Anzeigenamen steht eine E-Mail-Adresse, die nicht zur echten Absenderadresse "
            "passt. Viele Mailprogramme zeigen nur den Anzeigenamen.",
            [f"Angezeigt: {shown.group(0)}", f"Tatsächlich: {from_addr}"],
        ))

    reply_addrs = [a for _, a in getaddresses([headers.get("reply_to", "")]) if "@" in a]
    for reply in reply_addrs:
        if from_domain and registrable_domain(_domain(reply)) != registrable_domain(from_domain):
            findings.append(finding(
                "medium", "mail.reply-to-mismatch",
                "Antworten gehen an eine andere Domain als der Absender",
                "Die Antwortadresse (Reply-To) gehört zu einer anderen Domain. Betrüger "
                "nutzen das, um Antworten auf ein eigenes Postfach umzuleiten.",
                [f"Von: {from_addr}", f"Antwort an: {reply}"],
            ))
            break

    _, return_path = parseaddr(headers.get("return_path", ""))
    if return_path and from_domain and registrable_domain(_domain(return_path)) != registrable_domain(from_domain):
        findings.append(finding(
            "low", "mail.return-path-mismatch",
            "Technischer Absender (Return-Path) weicht vom sichtbaren Absender ab",
            "Bei Newsletter-Diensten normal, bei persönlichen Nachrichten ungewöhnlich.",
            [f"Von: {from_addr}", f"Return-Path: {return_path}"],
        ))

    if auth["dmarc"] == "fail":
        findings.append(finding(
            "high", "mail.dmarc-fail",
            "Absenderprüfung fehlgeschlagen (DMARC)",
            f"Die Domain „{from_domain}“ hat festgelegt, wie echte Mails von ihr aussehen – "
            "diese Nachricht erfüllt das nicht. Der Absender ist sehr wahrscheinlich gefälscht.",
            headers.get("authentication_results", [])[:1],
        ))
    else:
        failed = [m.upper() for m in ("spf", "dkim") if auth[m] in ("fail", "softfail", "permerror")]
        if failed:
            findings.append(finding(
                "medium", "mail.auth-fail",
                f"Absenderprüfung fehlgeschlagen ({', '.join(failed)})",
                "Der sendende Server war nicht berechtigt bzw. die Signatur ist ungültig.",
                headers.get("authentication_results", [])[:1],
            ))
    if headers.get("received") and not headers.get("authentication_results"):
        findings.append(finding(
            "info", "mail.no-auth-results",
            "Keine Absenderprüfung (SPF/DKIM/DMARC) in den Kopfzeilen vermerkt",
            "Ob der Absender echt ist, lässt sich aus dieser Datei nicht ablesen.",
        ))
    return auth, findings


def body_findings(parsed_html) -> list[dict]:
    """Checks on the structure of the HTML body (`parsed_html` from urls.parse_html)."""
    findings: list[dict] = []
    if any(form["password"] for form in parsed_html.forms):
        findings.append(finding(
            "high", "mail.password-form",
            "Nachricht enthält ein Passwort-Eingabefeld",
            "Kein seriöser Dienst fragt Passwörter direkt in einer E-Mail ab.",
            [form["action"] for form in parsed_html.forms if form["action"]][:3],
        ))
    elif parsed_html.forms:
        findings.append(finding(
            "medium", "mail.form", "Nachricht enthält ein Formular",
            "Eingaben würden an einen fremden Server gesendet.",
            [form["action"] for form in parsed_html.forms if form["action"]][:3],
        ))
    if parsed_html.active_tags:
        findings.append(finding(
            "medium", "mail.active-content",
            "Nachricht enthält aktive Inhalte (Skripte/eingebettete Objekte)",
            "Normale Mailprogramme führen das nicht aus – in einer E-Mail hat es nichts zu suchen. "
            "In der Ansicht hier wurde es entfernt.",
            sorted(parsed_html.active_tags),
        ))
    if parsed_html.meta_refresh:
        findings.append(finding(
            "medium", "mail.meta-refresh", "Nachricht versucht eine automatische Weiterleitung",
            "", parsed_html.meta_refresh[:2],
        ))
    if parsed_html.remote_images:
        findings.append(finding(
            "info", "mail.remote-images",
            "1 externes Bild blockiert" if len(parsed_html.remote_images) == 1
            else f"{len(parsed_html.remote_images)} externe Bilder blockiert",
            "Externe Bilder verraten dem Absender, dass und wann die Nachricht geöffnet wurde "
            "(Tracking). Sie werden hier nicht geladen.",
        ))
    return findings
