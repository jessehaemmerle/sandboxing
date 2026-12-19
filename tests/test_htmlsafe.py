"""The sanitiser is the inner wall around hostile mail HTML."""

import re

import pytest

from mailsandbox.analysis.htmlsafe import sanitize_mail_html
from mailsandbox.analysis.urls import assess_link, defang, registrable_domain

ATTACKS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)><script>alert(1)</script></svg>",
    "<a href=\"javascript:alert(1)\">x</a>",
    "<a href='https://evil.example'>x</a>",
    "<A HREF=https://evil.example>x</A>",
    "<a hRef\n=\n'https://evil.example'>x</a>",
    "<iframe src=https://evil.example></iframe>",
    "<form action=https://evil.example><input type=password><button>ok</button></form>",
    "<meta http-equiv=refresh content='0;url=https://evil.example'>",
    "<link rel=stylesheet href=https://evil.example/x.css>",
    "<style>@import url(https://evil.example/x.css); body{background:url(https://evil.example/y)}</style>",
    "<div style=\"background-image:url(https://evil.example/t.gif)\">x</div>",
    "<div style=\"position:fixed;top:0;left:0;width:100%;height:100%\">overlay</div>",
    "<img src=https://tracker.example/p.gif>",
    "<img src='data:image/svg+xml;base64,PHN2Zz48c2NyaXB0PmFsZXJ0KDEpPC9zY3JpcHQ+PC9zdmc+'>",
    "<object data=https://evil.example/x.swf></object><embed src=https://evil.example/x.swf>",
    "<base href=https://evil.example/>",
    "<math><mtext><table><mglyph><style><!--</style><img title=\"--&gt;&lt;img src=1 onerror=alert(1)&gt;\">",
    "<noscript><p title=\"</noscript><img src=x onerror=alert(1)>\">",
    "<video src=https://evil.example/v.mp4 autoplay></video><audio src=https://evil.example/a.mp3>",
    "<a href=\"https://evil.example\" target=_top ping=https://evil.example/p>x</a>",
    "<body background=https://evil.example/b.gif onload=alert(1)>",
    "<table background=https://evil.example/b.gif><td background=https://evil.example/c.gif>x</td></table>",
]


def body_of(document: str) -> str:
    return document.split("<body>", 1)[1].rsplit("</body>", 1)[0]


@pytest.mark.parametrize("attack", ATTACKS)
def test_attack_is_neutralised(attack):
    document, _ = sanitize_mail_html(attack)
    body = body_of(document)
    tags = re.findall(r"<[^>]+>", body)
    joined = " ".join(tags).lower()
    assert not re.search(r"<\s*(script|iframe|form|input|button|object|embed|meta|link|base|style|svg|math|video|audio)\b", joined)
    assert not re.search(r"\son\w+\s*=", joined), "event handler survived"
    assert not re.search(r"\s(href|action|background|ping|target|srcset)\s*=", joined), "navigable attribute survived"
    assert "url(" not in joined and "position" not in joined
    for src in re.findall(r'\ssrc="([^"]*)"', joined):
        assert re.match(r"data:image/(png|jpeg|gif|webp);base64,", src)


def test_link_target_stays_visible_but_dead():
    document, _ = sanitize_mail_html('<a href="https://evil.example/login">Zur Bank</a>')
    assert '<a data-href="https://evil.example/login">Zur Bank</a>' in document


def test_remote_images_are_dropped_and_inline_images_resolved():
    pixel = "data:image/png;base64,iVBORw0KGgo="
    document, stats = sanitize_mail_html(
        '<img src="cid:logo@x"><img src="http://t.example/p.gif"><img src="cid:unbekannt">', {"logo@x": pixel})
    assert stats == {"inline_images": 1}
    assert f'src="{pixel}"' in document and "t.example" not in document and "cid:" not in document


def test_formatting_survives():
    document, _ = sanitize_mail_html('<p style="color:#333;font-weight:bold">Hallo <b>Welt</b></p><table><tr><td>1</td></tr></table>')
    body = body_of(document)
    assert "<b>Welt</b>" in body and "<td>1</td>" in body and "color:#333" in body


def test_wrapper_declares_its_own_csp():
    document, _ = sanitize_mail_html("<p>x</p>")
    assert "default-src 'none'" in document


# -- links --------------------------------------------------------------------

def test_registrable_domain():
    assert registrable_domain("login.mail.example.com") == "example.com"
    assert registrable_domain("shop.example.co.uk") == "example.co.uk"
    assert registrable_domain("www.orf.at") == "orf.at"


def test_defang():
    assert defang("https://evil.example/a.b?c=d") == "hxxps://evil[.]example/a.b?c=d"


@pytest.mark.parametrize("url,text,flag", [
    ("http://192.168.1.5/login", "", "ip-host"),
    ("http://3232235777/", "", "ip-host"),
    ("https://paypal.com@evil.example/", "", "userinfo"),
    ("https://xn--pypal-4ve.com/", "", "punycode"),
    ("javascript:alert(1)", "klick", "dangerous-scheme"),
    ("https://evil.example/x", "www.sparkasse.at", "text-mismatch"),
    ("https://cdn.example.org/setup.exe", "", "risky-download"),
    ("https://bit.ly/abc", "", "shortener"),
])
def test_link_flags(url, text, flag):
    assert flag in assess_link({"url": url, "text": text})["flags"]


@pytest.mark.parametrize("url,text", [
    ("https://www.example.org/konto", "Zum Konto"),
    ("https://shop.example.org/a", "shop.example.org"),
    ("https://www.example.org/", "https://example.org"),
])
def test_ordinary_links_are_not_flagged(url, text):
    assert assess_link({"url": url, "text": text})["flags"] == []
