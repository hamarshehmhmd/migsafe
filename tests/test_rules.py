from __future__ import annotations

from pathlib import Path

import pytest

from migsafe.rules import list_rules, match_statement, split_statements, suggest_rewrite
from migsafe.scan import scan_file, scan_text

FIXTURES = Path(__file__).parent / "fixtures"

EXPECTED = {
    "ms001.sql": {"MS001"},
    "ms002.sql": {"MS002"},
    "ms003.sql": {"MS003"},
    "ms004.sql": {"MS004"},
    "ms005.sql": {"MS005"},
    "ms006.sql": {"MS006"},
    "ms007.sql": {"MS007"},
    "ms008.sql": {"MS008"},
    "ms009.sql": {"MS009"},
    "ms010.sql": {"MS010"},
    "ms011.sql": {"MS011"},
    "ms012.sql": {"MS012", "MS003"},  # expression index also matches plain create-index
    "ms013.sql": {"MS013"},
    "ms014.sql": {"MS014"},
}


def test_at_least_twelve_rules():
    assert len(list_rules()) >= 12


@pytest.mark.parametrize("name,ids", list(EXPECTED.items()))
def test_fixture_hits_expected_rules(name, ids):
    text = (FIXTURES / name).read_text()
    findings = scan_text(text, file=name)
    got = {f.rule_id for f in findings}
    assert ids <= got, f"{name}: expected {ids}, got {got}"


def test_safe_fixture_clean():
    findings = scan_file(FIXTURES / "safe.sql")
    assert findings == []


def test_comments_ignored():
    sql = """
    -- ALTER TABLE t ADD COLUMN created_at timestamptz DEFAULT now();
    /* CREATE INDEX t_x ON t (x); */
    ALTER TABLE t ADD COLUMN nickname text;
    """
    assert scan_text(sql) == []


def test_split_preserves_line_numbers():
    sql = "SELECT 1;\n\nALTER TABLE t ADD COLUMN x int DEFAULT now();\n"
    stmts = split_statements(sql)
    assert any("DEFAULT now()" in s for _, s in stmts)
    line, stmt = next((ln, s) for ln, s in stmts if "DEFAULT now()" in s)
    assert line == 3


def test_suggest_rewrite():
    hits = suggest_rewrite("CREATE INDEX t_x ON t (x);")
    assert any(r.id == "MS003" for r, _ in hits)


def test_not_valid_fk_is_safe():
    sql = "ALTER TABLE t ADD CONSTRAINT t_fk FOREIGN KEY (u) REFERENCES users(id) NOT VALID;"
    ids = {f.rule_id for f in scan_text(sql)}
    assert "MS007" not in ids


def test_concurrent_index_safe():
    assert scan_text("CREATE INDEX CONCURRENTLY t_x ON t (x);") == []
    assert scan_text("DROP INDEX CONCURRENTLY t_x;") == []
