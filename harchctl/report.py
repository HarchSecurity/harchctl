"""Unified report rendering — one schema from every engine."""
from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from .engines import SEVERITY_ORDER, Finding

BANNER = "# Harch Security — Unified Analysis Report"


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Same path+line+title from different engines counts once."""
    seen: set[tuple] = set()
    out = []
    for f in sorted(findings, key=lambda x: (x.path, x.line, x.title)):
        key = (Path(f.path).name, f.line, f.title)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def rank(findings: list[Finding]) -> list[Finding]:
    """Severity first, then path:line for stable, reviewable order."""
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9),
                                           f.path, f.line))


def counts_by(findings: list[Finding], attr: str) -> dict:
    return dict(Counter(getattr(f, attr) for f in findings))


def render_markdown(findings: list[Finding], target: str,
                    engines_used: list[str]) -> str:
    lines = [BANNER, ""]
    lines.append(f"- **Generated**: {datetime.now(UTC).isoformat()[:19]}Z")
    lines.append(f"- **Target**: `{target}`")
    lines.append(f"- **Engines**: {', '.join(engines_used)}")
    lines.append(f"- **Findings**: {len(findings)} "
                 f"(critical {sum(1 for f in findings if f.severity=='critical')}, "
                 f"high {sum(1 for f in findings if f.severity=='high')}, "
                 f"medium {sum(1 for f in findings if f.severity=='medium')}, "
                 f"low {sum(1 for f in findings if f.severity=='low')}, "
                 f"info {sum(1 for f in findings if f.severity=='info')})")
    lines.append("")
    if not findings:
        lines.append("No findings. Target looks clean for the engines run.")
        return "\n".join(lines)

    sev_emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡",
                 "low": "🔵", "info": "⚪"}
    cur = None
    for f in findings:
        if f.severity != cur:
            cur = f.severity
            lines += [f"## {sev_emoji.get(cur, '')} {cur.upper()}", ""]
        cvss = f" · CVSS {f.cvss:.1f}" if f.cvss else ""
        lines.append(f"### {f.title} `{f.cwe}`{cvss}")
        lines.append(f"- **Where**: `{f.path}:{f.line}`")
        lines.append(f"- **Engine**: {f.source}")
        if "verified-false-positive" in f.tags:
            lines.append("- **Status**: likely false positive "
                         "(auto-verify heuristic) — review before filing")
        if f.explanation:
            lines.append(f"- **Why**: {f.explanation}")
        if f.fix:
            lines.append(f"- **Fix**: {f.fix}")
        lines.append("")
    return "\n".join(lines)


def render_json(findings: list[Finding], target: str,
                engines_used: list[str]) -> str:
    return json.dumps({
        "generated": datetime.now(UTC).isoformat()[:19] + "Z",
        "target": target, "engines": engines_used,
        "total": len(findings),
        "by_severity": counts_by(findings, "severity"),
        "by_engine": counts_by(findings, "source"),
        "findings": [f.to_dict() for f in findings],
    }, indent=2)


def write_report(findings: list[Finding], target: str,
                 engines_used: list[str], out_path: str) -> str:
    findings = rank(dedupe(findings))
    if out_path.endswith(".json"):
        text = render_json(findings, target, engines_used)
    else:
        text = render_markdown(findings, target, engines_used)
    Path(out_path).write_text(text, encoding="utf-8")
    return out_path
