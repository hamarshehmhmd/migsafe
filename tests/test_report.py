from __future__ import annotations

from migsafe.report import (
    format_annotations,
    format_findings,
    format_json,
    should_fail,
    summary_line,
    worst_severity,
)
from migsafe.rules import Finding


def _f(sev="high"):
    return Finding(
        rule_id="MS003",
        severity=sev,
        file="a.sql",
        line=2,
        statement="CREATE INDEX x ON t (c);",
        why="locks",
        rewrite="CONCURRENTLY",
    )


def test_format_and_fail():
    findings = [_f("critical"), _f("medium")]
    text = format_findings(findings, color=False)
    assert "MS003" in text
    assert "CRITICAL" in text
    assert should_fail(findings, ["high", "critical"])
    assert not should_fail([_f("medium")], ["high", "critical"])
    assert worst_severity(findings) == "critical"
    assert "2 finding" in summary_line(findings)
    assert "MS003" in format_json(findings)
    ann = format_annotations(findings)
    assert "::error" in ann
