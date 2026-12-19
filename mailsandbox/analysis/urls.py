"""Extract links from mail bodies and judge them the way a phishing analyst would."""

from __future__ import annotations

import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

from ..findings import finding

MAX_LINKS = 300

_URL_IN_TEXT = re.compile(r"""(?i)\b((?:https?|ftp)://[^\s<>"'\]\)]+|www\.[^\s<>"'\]\)]+)""")
_DOMAIN_IN_TEXT = re.compile(r"(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b")

# Second-level public suffixes, enough to compare "registrable" domains sensibly
# without shipping the full Public Suffix List.
_TWO_LEVEL_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.at", "or.at", "gv.at", "ac.at", "com.au",
    "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "com.tr",
    "com.mx", "co.za", "co.in", "com.sg", "com.hk", "co.kr", "com.pl", "com.ua", "co.il",
}
_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "t.ly", "rb.gy", "shorturl.at", "tiny.cc", "s.id", "lnkd.in", "qrco.de",
}
_RISKY_DOWNLOAD = re.compile(
    r"(?i)\.(exe|scr|msi|bat|cmd|ps1|vbs|js|jse|hta|jar|lnk|iso|img|vhd|dll|apk|one|docm|xlsm)$"
)
_DANGEROUS_SCHEMES = {"javascript", "vbscript", "data", "file", "ms-msdt", "search-ms", "smb"}


def registrable_domain(host: str) -> str:
    host = host.lower().strip(".")
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def defang(url: str) -> str:
    """Make a URL unclickable for display/copying (hxxps://example[.]com)."""
    out = re.sub(r"(?i)^http", "hxxp", url.strip())
    scheme, sep, rest = out.partition("://")
    if not sep:
        return out.replace(".", "[.]")
    authority, slash, path = rest.partition("/")
    return f"{scheme}://{authority.replace('.', '[.]')}{slash}{path}"


class _LinkParser(HTMLParser):
    """Tolerant collector – this never renders anything, it only reads."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[dict] = []
        self.forms: list[dict] = []
        self.remote_images: list[str] = []
        self.active_tags: set[str] = set()
        self.meta_refresh: list[str] = []
        self._open_link: dict | None = None
        self._open_form: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self._open_link = {"url": a["href"].strip(), "text": ""}
            self.links.append(self._open_link)
        elif tag == "area" and a.get("href"):
            self.links.append({"url": a["href"].strip(), "text": ""})
        elif tag == "form":
            self._open_form = {"action": a.get("action", "").strip(), "password": False}
            self.forms.append(self._open_form)
        elif tag == "input" and a.get("type", "").lower() == "password":
            if self._open_form is None:
                self._open_form = {"action": "", "password": False}
                self.forms.append(self._open_form)
            self._open_form["password"] = True
        elif tag == "img":
            src = a.get("src", "").strip()
            if re.match(r"(?i)^(https?:)?//", src):
                self.remote_images.append(src)
        elif tag in ("script", "iframe", "object", "embed", "applet"):
            self.active_tags.add(tag)
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh.append(a.get("content", ""))

    def handle_endtag(self, tag):
        if tag == "a":
            self._open_link = None
        elif tag == "form":
            self._open_form = None

    def handle_data(self, data):
        if self._open_link is not None and len(self._open_link["text"]) < 300:
            self._open_link["text"] += data


def parse_html(html: str) -> _LinkParser:
    parser = _LinkParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass  # keep whatever was collected before the parser gave up
    for link in parser.links:
        link["text"] = " ".join(link["text"].split())
    return parser


def links_from_text(text: str) -> list[dict]:
    seen, out = set(), []
    for match in _URL_IN_TEXT.finditer(text):
        url = match.group(1).rstrip(".,;:!?")
        if url.lower().startswith("www."):
            url = "http://" + url
        if url not in seen:
            seen.add(url)
            out.append({"url": url, "text": ""})
    return out


def _host_flags(host: str) -> list[str]:
    flags = []
    bare = host.strip("[]")
    try:
        ipaddress.ip_address(bare)
        return ["ip-host"]
    except ValueError:
        pass
    if re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", bare, re.IGNORECASE):
        return ["ip-host"]  # decimal/hex-encoded IP such as http://3232235777/
    if "xn--" in bare or any(ord(ch) > 127 for ch in bare):
        flags.append("punycode")
    if registrable_domain(bare) in _SHORTENERS:
        flags.append("shortener")
    return flags


def assess_link(link: dict) -> dict:
    """Annotate one link with flags; returns a display-safe record."""
    url = link["url"]
    text = link.get("text", "")
    flags: list[str] = []
    host = ""
    try:
        parts = urlsplit(url if "://" in url or ":" in url[:12] else "http://" + url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        if scheme in _DANGEROUS_SCHEMES:
            flags.append("dangerous-scheme")
        if scheme in ("http", "https", "ftp", ""):
            if parts.username is not None or "@" in parts.netloc:
                flags.append("userinfo")
            flags.extend(_host_flags(host))
            try:
                if parts.port and parts.port not in (80, 443, 8080, 8443):
                    flags.append("odd-port")
            except ValueError:
                flags.append("odd-port")
            if _RISKY_DOWNLOAD.search(parts.path or ""):
                flags.append("risky-download")
    except ValueError:
        flags.append("malformed")

    # The classic: the visible text shows one site, the link goes to another.
    if host and text:
        shown = _URL_IN_TEXT.search(text) or _DOMAIN_IN_TEXT.search(text)
        if shown:
            shown_host = shown.group(1)
            shown_host = re.sub(r"(?i)^[a-z]+://", "", shown_host).split("/")[0].split("@")[-1].split(":")[0]
            if shown_host.lower().startswith("www."):
                shown_host = shown_host[4:]
            if "." in shown_host and registrable_domain(shown_host) != registrable_domain(host):
                flags.append("text-mismatch")

    return {
        "url": defang(url)[:600],
        "host": host,
        "text": text[:200],
        "flags": sorted(set(flags)),
    }


_FLAG_FINDINGS = {
    "text-mismatch": (
        "medium", "Linktext zeigt eine andere Adresse als das tatsächliche Ziel",
        "Der sichtbare Text nennt eine Website, der Link führt aber woanders hin. "
        "Bei Newslettern kann das harmloses Klick-Tracking sein – bei Aufforderungen "
        "zum Anmelden oder Bezahlen ist es ein klassisches Phishing-Merkmal.",
    ),
    "ip-host": (
        "high", "Link führt direkt zu einer IP-Adresse",
        "Seriöse Dienste verlinken auf Domainnamen, nicht auf nackte IP-Adressen.",
    ),
    "userinfo": (
        "high", "Link mit verstecktem Ziel (Zugangsdaten-Trick mit „@“)",
        "Alles vor dem „@“ wird vom Browser ignoriert – so lässt sich eine bekannte "
        "Adresse vortäuschen, während das echte Ziel dahinter steht.",
    ),
    "punycode": (
        "medium", "Link mit Sonderzeichen-Domain (mögliche Buchstaben-Verwechslung)",
        "Domains mit internationalen Zeichen können bekannten Namen täuschend ähnlich sehen.",
    ),
    "dangerous-scheme": (
        "high", "Link mit gefährlichem Protokoll",
        "Links mit javascript:, data:, file: oder ähnlichen Protokollen führen Code aus "
        "oder greifen auf lokale Ressourcen zu.",
    ),
    "risky-download": (
        "medium", "Link lädt direkt eine ausführbare Datei",
        "Das Linkziel endet auf eine Programm-, Skript- oder Abbild-Dateiendung.",
    ),
    "shortener": (
        "low", "Kurzlink verschleiert das eigentliche Ziel",
        "Das tatsächliche Ziel ist erst nach dem Aufruf sichtbar.",
    ),
    "odd-port": ("low", "Link verwendet einen ungewöhnlichen Port", ""),
    "malformed": ("low", "Fehlerhaft aufgebauter Link", ""),
}


def assess_links(raw_links: list[dict]) -> tuple[list[dict], list[dict]]:
    """Return (display records, findings) for a list of {"url", "text"} links."""
    records, seen = [], set()
    for link in raw_links:
        url = link.get("url", "")
        if not url or url.startswith("#") or url.lower().startswith(("mailto:", "tel:", "cid:")):
            continue
        key = (url, link.get("text", ""))
        if key in seen:
            continue
        seen.add(key)
        records.append(assess_link(link))
        if len(records) >= MAX_LINKS:
            break

    findings = []
    for flag, (severity, title, detail) in _FLAG_FINDINGS.items():
        hits = [r for r in records if flag in r["flags"]]
        if not hits:
            continue
        evidence = [
            (f"„{r['text']}“ → {r['url']}" if r["text"] and flag == "text-mismatch" else r["url"])
            for r in hits[:6]
        ]
        if len(hits) > 6:
            evidence.append(f"… und {len(hits) - 6} weitere")
        findings.append(finding(severity, f"link.{flag}", title, detail, evidence))
    return records, findings
