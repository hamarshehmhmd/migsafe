from __future__ import annotations

from pathlib import Path

from migsafe.discover import iter_files
from migsafe.scan import scan_paths

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def test_discovers_migrations_folder():
    files = iter_files([str(EXAMPLES / "dangerous")])
    names = {f.name for f in files}
    assert "001_add_column_now.sql" in names
    assert "migration.sql" in names  # prisma


def test_scan_dangerous_has_high_or_critical():
    findings = scan_paths([str(EXAMPLES / "dangerous")])
    assert findings
    assert any(f.severity in ("high", "critical") for f in findings)


def test_scan_safe_clean_or_low():
    findings = scan_paths([str(EXAMPLES / "safe")])
    assert not any(f.severity in ("high", "critical") for f in findings)


def test_direct_file_path():
    f = EXAMPLES / "dangerous" / "migrations" / "001_add_column_now.sql"
    findings = scan_paths([str(f)])
    assert any(x.rule_id == "MS001" for x in findings)
