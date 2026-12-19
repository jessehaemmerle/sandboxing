"""Findings and the verdict derived from them.

A finding is a plain dict so reports stay JSON-serialisable end to end:
    {"severity", "code", "title", "detail", "evidence": [str, ...]}

Verdict rules are deliberately simple and explainable (shown in the UI):
    malicious   any critical finding
    suspicious  any high finding, or two or more medium findings
    notice      one medium finding, or the analysis was incomplete
    clean       nothing above "low"
"clean" only ever means "nothing found" – never "proven harmless".
"""

from __future__ import annotations

SEVERITIES = ("info", "low", "medium", "high", "critical")
_RANK = {name: i for i, name in enumerate(SEVERITIES)}

VERDICTS = ("clean", "notice", "suspicious", "malicious")


def finding(severity: str, code: str, title: str, detail: str = "", evidence=None) -> dict:
    if severity not in _RANK:
        raise ValueError(f"unknown severity: {severity}")
    items = [str(e)[:500] for e in (evidence or [])][:12]
    return {
        "severity": severity,
        "code": code,
        "title": title,
        "detail": detail,
        "evidence": items,
    }


def severity_rank(severity: str) -> int:
    return _RANK.get(severity, 0)


def iter_nodes(node: dict):
    """Depth-first walk over the file tree of a report."""
    yield node
    for child in node.get("children", []):
        yield from iter_nodes(child)


def all_findings(root: dict) -> list[dict]:
    """Every finding in the tree, annotated with the file it belongs to."""
    out = []
    for node in iter_nodes(root):
        for f in node.get("findings", []):
            out.append({**f, "node": node.get("id"), "file": node.get("name")})
    out.sort(key=lambda f: -severity_rank(f["severity"]))
    return out


def compute_verdict(findings: list[dict], incomplete: bool = False) -> dict:
    counts = {name: 0 for name in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    if counts["critical"]:
        level = "malicious"
    elif counts["high"] or counts["medium"] >= 2:
        level = "suspicious"
    elif counts["medium"] or incomplete:
        level = "notice"
    else:
        level = "clean"
    return {"level": level, "counts": counts, "incomplete": incomplete}
