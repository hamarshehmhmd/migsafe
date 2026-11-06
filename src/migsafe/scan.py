"""Scan migration files and produce findings."""
from __future__ import annotations

from pathlib import Path
from typing import Iterable, List, Optional, Sequence

from . import discover
from .rules import Finding, match_statement, split_statements


def scan_text(sql: str, file: str = "<stdin>") -> List[Finding]:
    findings: List[Finding] = []
    for line, stmt in split_statements(sql):
        findings.extend(match_statement(stmt, file, line))
    return findings


def scan_paths(
    paths: Sequence[str],
    globs: Optional[Sequence[str]] = None,
) -> List[Finding]:
    files = discover.iter_files(paths, globs=globs or discover.DEFAULT_GLOBS)
    findings: List[Finding] = []
    for fp in files:
        try:
            text = discover.read_text(fp)
        except OSError:
            continue
        findings.extend(scan_text(text, str(fp)))
    return findings


def scan_file(path: str | Path) -> List[Finding]:
    fp = Path(path)
    return scan_text(discover.read_text(fp), str(fp))
