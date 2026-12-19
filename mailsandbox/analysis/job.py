"""Entry point of the isolated analysis process.

    python -I -m mailsandbox.analysis.job <input-file> <output-dir> <display-name>

This is the only code that parses untrusted bytes. It is started once per
upload by `mailsandbox.runner`, without network access where the platform
allows it, and limits itself before reading a single byte of input.
It writes <output-dir>/report.json plus artifacts/ and nodes/.
"""

from __future__ import annotations

import json
import os
import resource
import sys
from pathlib import Path


def _limit(kind: int, value: int) -> None:
    try:
        _, hard = resource.getrlimit(kind)
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)
        resource.setrlimit(kind, (value, value))
    except (ValueError, OSError):
        pass


def apply_limits() -> None:
    _limit(resource.RLIMIT_CORE, 0)
    _limit(resource.RLIMIT_CPU, int(os.environ.get("MAILSANDBOX_JOB_CPU_SECONDS", "240")))
    _limit(resource.RLIMIT_FSIZE, 300 * 1024 * 1024)
    _limit(resource.RLIMIT_NOFILE, 512)
    _limit(resource.RLIMIT_AS, int(os.environ.get("MAILSANDBOX_JOB_MEMORY_MB", "4096")) * 1024 * 1024)


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print("usage: job <input> <outdir> <name>", file=sys.stderr)
        return 2
    apply_limits()
    os.umask(0o077)
    input_path, out_dir, name = Path(argv[1]), Path(argv[2]), argv[3]

    from .core import Context, analyze_file

    ctx = Context(
        out_dir,
        out_dir / "work",
        allow_render=os.environ.get("MAILSANDBOX_ALLOW_RENDER") == "1",
        yara_extra=os.environ.get("YARA_EXTRA_RULES") or None,
    )
    data = input_path.read_bytes()
    root = analyze_file(ctx, data, name)
    report = {
        "root": root,
        "truncated": ctx.truncated,
        "engines": {
            "yara": ctx.yara.status(),
            "render": {"enabled": ctx.allow_render},
        },
        "stats": {"files": ctx.node_count, "bytes": ctx.total_bytes},
    }
    tmp = out_dir / "report.json.tmp"
    tmp.write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
    tmp.rename(out_dir / "report.json")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
