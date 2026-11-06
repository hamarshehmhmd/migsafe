from __future__ import annotations

from migsafe.live import TableStats, enrich
from migsafe.rules import Finding


def _f(rule="MS003", sev="high", table="users"):
    return Finding(
        rule_id=rule,
        severity=sev,
        file="m.sql",
        line=1,
        statement="CREATE INDEX x ON users (email);",
        why="why",
        rewrite="fix",
        table=table,
    )


def test_enrich_bumps_large_table():
    stats = {"users": TableStats(name="public.users", bytes=500_000_000, est_rows=5_000_000)}
    findings = enrich([_f()], stats)
    assert findings[0].severity == "critical"
    assert findings[0].table_bytes == 500_000_000
    assert "severity raised" in findings[0].why


def test_enrich_small_table_unchanged():
    stats = {"users": TableStats(name="public.users", bytes=1000, est_rows=10)}
    findings = enrich([_f()], stats)
    assert findings[0].severity == "high"
    assert findings[0].table_bytes == 1000


def test_enrich_missing_table():
    findings = enrich([_f()], {})
    assert findings[0].table_bytes is None
