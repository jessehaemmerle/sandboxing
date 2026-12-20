"""Turn hostile mail HTML into something that is safe to look at.

Layers, from the inside out:
  1. This module: allow-list sanitising with nh3 (Rust "ammonia"). No scripts,
     no forms, no frames, no links you can click, no remote resources.
  2. The gateway serves the result with `Content-Security-Policy: sandbox;
     default-src 'none'` – even a sanitiser bypass could not run script or
     load anything.
  3. The browser shows it in an <iframe sandbox>.
"""

from __future__ import annotations

import re

import nh3

_TAGS = {
    "a", "abbr", "b", "bdi", "bdo", "big", "blockquote", "br", "caption", "center", "cite",
    "code", "col", "colgroup", "dd", "del", "div", "dl", "dt", "em", "font", "h1", "h2", "h3",
    "h4", "h5", "h6", "hr", "i", "img", "ins", "li", "ol", "p", "pre", "q", "s", "small",
    "span", "strike", "strong", "sub", "sup", "table", "tbody", "td", "tfoot", "th", "thead",
    "tr", "tt", "u", "ul",
}
_GLOBAL_ATTRS = {
    "style", "align", "valign", "bgcolor", "color", "width", "height", "border",
    "cellpadding", "cellspacing", "colspan", "rowspan", "dir", "lang", "title", "face", "size",
}
_ATTRIBUTES = {
    "*": _GLOBAL_ATTRS,
    "a": {"data-href"},
    "img": {"src", "alt"},
}
# Layout/typography only – nothing that can take a URL or escape the flow.
_STYLE_PROPERTIES = {
    "background-color", "border", "border-bottom", "border-collapse", "border-color",
    "border-left", "border-radius", "border-right", "border-spacing", "border-style",
    "border-top", "border-width", "color", "display", "font", "font-family", "font-size",
    "font-style", "font-weight", "height", "line-height", "margin",
    "margin-bottom", "margin-left", "margin-right", "margin-top", "max-width", "min-width",
    "padding", "padding-bottom", "padding-left", "padding-right", "padding-top",
    "text-align", "text-decoration", "text-transform", "vertical-align",
    "white-space", "width", "word-break", "word-wrap",
}

_WRAPPER = """<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'">
<style>
html{{background:#fff}}
body{{margin:16px;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1b1f24;overflow-wrap:anywhere}}
img{{max-width:100%;height:auto}}
table{{max-width:100%}}
a[data-href]{{color:#0b57d0;text-decoration:underline;cursor:not-allowed}}
a[data-href]:hover::after,a[data-href]:focus::after{{all:initial;content:" \2192  " attr(data-href);
  display:inline-block;background:#fff4ce;color:#5c3b00;border:1px solid #e0b040;border-radius:4px;
  padding:1px 6px;margin-left:4px;font:12px/1.4 ui-monospace,monospace;letter-spacing:normal;
  overflow-wrap:anywhere}}
</style></head><body>
{body}
</body></html>
"""


def sanitize_mail_html(html: str, cid_images: dict[str, str] | None = None) -> tuple[str, dict]:
    """Return (standalone safe HTML document, statistics).

    `cid_images` maps Content-IDs of inline attachments to data: URIs of
    images that were already re-encoded by us.
    """
    cid_images = cid_images or {}
    stats = {"inline_images": 0}

    # Keep the link target visible (hover) but not followable. The sanitiser
    # below does not allow `href` at all, so anything this rename misses is
    # simply dropped – safety never depends on this regex.
    # A data-href the sender wrote himself would win over ours (first attribute
    # counts) and show a target of his choosing – remove those first.
    html = re.sub(r"(?i)data-href", "data-removed", html)
    html = re.sub(r"(?i)\bhref(\s*=)", r"data-href\1", html)

    def _replace_cid(match: re.Match) -> str:
        cid = match.group(2).strip().strip("<>")
        uri = cid_images.get(cid)
        return f'src="{uri}"' if uri else match.group(0)

    html = re.sub(r"""(?i)\bsrc\s*=\s*(["']?)cid:([^"'\s>]+)\1""", _replace_cid, html)

    ours = set(cid_images.values())

    def _filter(tag: str, attr: str, value: str):
        if attr == "src":
            # Only images we decoded and re-encoded ourselves are shown; data:
            # URIs supplied by the sender never reach the browser's decoders.
            if value in ours:
                stats["inline_images"] += 1
                return value
            return None
        return value

    body = nh3.clean(
        html,
        tags=_TAGS,
        clean_content_tags={"script", "style", "title", "head", "noscript", "template", "svg", "math"},
        attributes=_ATTRIBUTES,
        attribute_filter=_filter,
        filter_style_properties=_STYLE_PROPERTIES,
        url_schemes={"data"},
        strip_comments=True,
        link_rel=None,
    )
    return _WRAPPER.format(body=body), stats
