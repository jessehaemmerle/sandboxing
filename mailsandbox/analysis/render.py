"""Produce harmless representations of files: pixels and plain text only.

This is the "content disarm" idea used by tools like Dangerzone: whatever the
original file was, the browser only ever receives PNG images that *we*
encoded, or text that the UI inserts as text. Converters (Poppler,
LibreOffice) run inside the isolated job process, never in the web tier.
"""

from __future__ import annotations

import io
import os
import shutil
import signal
import subprocess
from pathlib import Path

MAX_PAGES = 6
MAX_IMAGE_SIDE = 1800
MAX_IMAGE_PIXELS = 60_000_000
TEXT_PREVIEW_CHARS = 20_000

_OFFICE_SUFFIX = {
    "doc": ".doc", "docx": ".docx", "xls": ".xls", "xlsx": ".xlsx", "ppt": ".ppt",
    "pptx": ".pptx", "rtf": ".rtf", "odf": ".odt",
}


def _run(cmd: list[str], cwd: Path, timeout: int) -> bool:
    """Run a converter in its own process group and kill that group on timeout.

    It deliberately stays in the job's session: if the job itself is killed,
    the runner ends everything in that session."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd),
        "TMPDIR": str(cwd),
        "LANG": "C.UTF-8",
    }
    try:
        proc = subprocess.Popen(
            cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, process_group=0,
        )
    except OSError:
        return False
    try:
        return proc.wait(timeout=timeout) == 0
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait()
        return False


def render_image(data: bytes, out_dir: Path, node_id: str) -> list[str]:
    """Decode an image and re-encode the pixels as a fresh PNG."""
    try:
        from PIL import Image
    except ImportError:
        return []
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(io.BytesIO(data)) as img:
            img.load()
            if img.mode not in ("RGB", "RGBA"):
                img = img.convert("RGBA" if "A" in img.getbands() or img.mode == "P" else "RGB")
            img.thumbnail((MAX_IMAGE_SIDE, MAX_IMAGE_SIDE))
            name = f"{node_id}-p1.png"
            img.save(out_dir / name, format="PNG", optimize=False)
            return [name]
    except Exception:
        return []


def _collect_pages(work: Path, out_dir: Path, node_id: str) -> list[str]:
    names = []
    for index, page in enumerate(sorted(work.glob("page-*.png"))[:MAX_PAGES], 1):
        if page.is_symlink() or not page.is_file():
            continue
        name = f"{node_id}-p{index}.png"
        shutil.move(str(page), out_dir / name)
        names.append(name)
    return names


def render_pdf(data: bytes, work_dir: Path, out_dir: Path, node_id: str) -> list[str]:
    if not shutil.which("pdftoppm"):
        return []
    work = work_dir / f"render-{node_id}"
    work.mkdir(parents=True, exist_ok=True)
    try:
        (work / "input.pdf").write_bytes(data)
        _run(["pdftoppm", "-png", "-r", "85", "-f", "1", "-l", str(MAX_PAGES),
              "input.pdf", "page"], work, timeout=45)
        return _collect_pages(work, out_dir, node_id)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def render_office(data: bytes, kind: str, work_dir: Path, out_dir: Path, node_id: str) -> list[str]:
    soffice = shutil.which("soffice") or shutil.which("libreoffice")
    if not soffice or kind not in _OFFICE_SUFFIX or not shutil.which("pdftoppm"):
        return []
    work = work_dir / f"render-{node_id}"
    work.mkdir(parents=True, exist_ok=True)
    try:
        source = work / f"input{_OFFICE_SUFFIX[kind]}"
        source.write_bytes(data)
        # Fresh throw-away profile: default macro security (never run unsigned
        # macros), no shared state between documents.
        ok = _run([
            soffice, f"-env:UserInstallation=file://{work}/profile", "--headless",
            "--norestore", "--nolockcheck", "--nodefault", "--nologo",
            "--convert-to", "pdf", "--outdir", str(work), str(source),
        ], work, timeout=120)
        pdf = work / "input.pdf"
        if not ok or pdf.is_symlink() or not pdf.is_file():
            return []
        _run(["pdftoppm", "-png", "-r", "85", "-f", "1", "-l", str(MAX_PAGES),
              "input.pdf", "page"], work, timeout=45)
        return _collect_pages(work, out_dir, node_id)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def text_preview(data: bytes) -> str:
    head = data[: TEXT_PREVIEW_CHARS * 4]
    if head.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = head.decode("utf-16", "replace")
    else:
        text = head.decode("utf-8", "replace")
    # Keep it printable; control characters could confuse terminals/copy-paste.
    text = "".join(ch if ch in "\n\t" or ch.isprintable() else "\ufffd" for ch in text)
    return text[:TEXT_PREVIEW_CHARS]


def hexdump(data: bytes, length: int = 512) -> str:
    lines = []
    chunk = data[:length]
    for offset in range(0, len(chunk), 16):
        row = chunk[offset:offset + 16]
        hexpart = " ".join(f"{b:02x}" for b in row)
        asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        lines.append(f"{offset:08x}  {hexpart:<47}  {asciipart}")
    return "\n".join(lines)
