"""Human / JSON / GitHub-annotation formatters."""
from __future__ import annotations

import json
from typing import Iterable, List, Sequence

from .rules import SEVERITY_RANK, Finding

COLORS = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[2m",
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
}


def _c(enabled: bool, name: str) -> str:
    return COLORS.get(name, "") if enabled else ""


def format_findings(findings: Sequence[Finding], color: bool = False) -> str:
    if not findings:
        return f"{_c(color, 'bold')}No risky migration patterns found.{_c(color, 'reset')}\n"
    lines: List[str] = []
    for f in findings:
        sev = f.severity.upper()
        col = _c(color, f.severity if f.severity in COLORS else "medium")
        reset = _c(color, "reset")
        dim = _c(color, "dim")
        bold = _c(color, "bold")
        loc = f"{f.file}:{f.line}"
        lines.append(f"{col}{bold}{sev}{reset} {bold}{f.rule_id}{reset}  {dim}{loc}{reset}")
        lines.append(f"  stmt: {f.statement}")
        lines.append(f"  why:  {f.why}")
        lines.append(f"  fix:  {f.rewrite}")
        if f.table_bytes is not None:
            lines.append(
                f"  live: table={f.table} bytes={f.table_bytes:,} est_rows={f.table_est_rows:,}"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def format_annotations(findings: Sequence[Finding]) -> str:
    """GitHub Actions workflow-command annotations."""
    lines = []
    for f in findings:
        level = "error" if SEVERITY_RANK.get(f.severity, 0) >= 3 else "warning"
        msg = f"{f.rule_id}: {f.why} Hint: {f.rewrite}".replace("\n", " ")
        # ::error file=...,line=...::message
        lines.append(f"::{level} file={f.file},line={f.line}::{msg}")
    return "\n".join(lines) + ("\n" if lines else "")


def format_json(findings: Sequence[Finding]) -> str:
    return json.dumps([f.as_dict() for f in findings], indent=2) + "\n"


def format_rules(color: bool = False) -> str:
    from .rules import list_rules

    lines = []
    for r in list_rules():
        col = _c(color, r.severity if r.severity in COLORS else "medium")
        reset = _c(color, "reset")
        lines.append(f"{col}{r.id}{reset}  {r.severity.upper():8}  {r.name}")
        lines.append(f"         {r.why}")
        lines.append(f"         rewrite: {r.rewrite}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def worst_severity(findings: Sequence[Finding]) -> str:
    if not findings:
        return "none"
    return max(findings, key=lambda f: SEVERITY_RANK.get(f.severity, 0)).severity


def should_fail(findings: Sequence[Finding], fail_on: Sequence[str]) -> bool:
    thresholds = {s.strip().lower() for s in fail_on if s.strip()}
    if not thresholds:
        thresholds = {"high", "critical"}
    return any(f.severity.lower() in thresholds for f in findings)


def summary_line(findings: Sequence[Finding]) -> str:
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    parts = [f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if s in counts]
    return f"{len(findings)} finding(s)" + (f" ({', '.join(parts)})" if parts else "")
