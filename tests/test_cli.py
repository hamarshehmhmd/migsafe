from __future__ import annotations

import json
from pathlib import Path

import pytest

from migsafe.cli import main

ROOT = Path(__file__).resolve().parents[1]
DANGER = ROOT / "examples" / "dangerous"
SAFE = ROOT / "examples" / "safe"
FIXTURES = Path(__file__).parent / "fixtures"


def test_version(capsys):
    assert main(["--version"]) == 0
    assert "migsafe" in capsys.readouterr().out


def test_rules(capsys):
    assert main(["rules", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data) >= 12
    assert {r["id"] for r in data} >= {"MS001", "MS003", "MS011"}


def test_check_dangerous_fails():
    assert main(["check", str(DANGER), "--color", "never"]) == 1


def test_check_safe_passes():
    assert main(["check", str(SAFE), "--color", "never"]) == 0


def test_check_json(capsys):
    rc = main(["check", str(DANGER / "migrations" / "001_add_column_now.sql"), "--format", "json"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data[0]["rule_id"] == "MS001"


def test_rewrite(capsys):
    assert main(["rewrite", str(FIXTURES / "ms003.sql")]) == 0
    out = capsys.readouterr().out
    assert "MS003" in out
    assert "CONCURRENTLY" in out


def test_no_args_help():
    assert main([]) == 2
