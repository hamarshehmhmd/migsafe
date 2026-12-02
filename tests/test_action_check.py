"""Regression tests for composite-action inputs.

GitHub Actions substitutes ``${{ }}`` into ``run:`` scripts before bash
parses them. Pasting ``inputs.path`` or ``inputs.fail-on`` into that script
runs attacker-controlled shell and can force a zero exit. Inputs are
environment values, and ``scripts/action_check.py`` builds argv itself.
"""
from __future__ import annotations

import importlib.util
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from migsafe import __version__

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "action_check.py"
ACTION = ROOT / "action.yml"
README = ROOT / "README.md"
EXAMPLES = ROOT / "examples"
SAFE = EXAMPLES / "safe"
DANGER = EXAMPLES / "dangerous"

_spec = importlib.util.spec_from_file_location("migsafe_action_check", SCRIPT)
assert _spec is not None and _spec.loader is not None
action_check = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(action_check)


def _run_bodies(text: str) -> list[str]:
    lines = text.splitlines()
    bodies: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        block = re.match(r"^(\s*)run:\s*\|\s*$", line)
        if block:
            i += 1
            buf: list[str] = []
            while i < len(lines):
                nxt = lines[i]
                if nxt.strip() and (len(nxt) - len(nxt.lstrip(" "))) <= len(block.group(1)):
                    break
                buf.append(nxt)
                i += 1
            bodies.append("\n".join(buf))
            continue
        inline = re.match(r"^\s*run:\s*([^|>].*)$", line)
        if inline:
            bodies.append(inline.group(1).strip())
        i += 1
    return bodies


def _check_run_body() -> str:
    bodies = [body.strip() for body in _run_bodies(ACTION.read_text(encoding="utf-8"))]
    matches = [body for body in bodies if "action_check.py" in body]
    assert matches == ['python "$GITHUB_ACTION_PATH/scripts/action_check.py"']
    return matches[0]


def _write_executable(path: Path, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def _python_on_path(directory: Path) -> None:
    _write_executable(
        directory / "python",
        "#!/bin/sh\nexec " + shlex.quote(sys.executable) + ' "$@"\n',
    )


def _argv_stub(directory: Path) -> None:
    _write_executable(
        directory / "migsafe",
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$MIGSAFE_ARGV_OUT\"\nexit 0\n",
    )


def _real_migsafe(directory: Path) -> None:
    _write_executable(
        directory / "migsafe",
        "#!/bin/sh\nexec " + shlex.quote(sys.executable) + ' -m migsafe "$@"\n',
    )


def _run_action(tmp_path: Path, env_updates: dict[str, str], *, real: bool = False) -> subprocess.CompletedProcess[str]:
    if os.name != "posix":
        pytest.skip("composite action run step uses bash")
    tmp_path.mkdir(parents=True, exist_ok=True)
    bin_dir = tmp_path / "bin"
    _python_on_path(bin_dir)
    if real:
        _real_migsafe(bin_dir)
    else:
        _argv_stub(bin_dir)
    env = os.environ.copy()
    env["PATH"] = str(bin_dir) + os.pathsep + env.get("PATH", "")
    env["GITHUB_ACTION_PATH"] = str(ROOT)
    env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
    env["MIGSAFE_ARGV_OUT"] = str(tmp_path / "argv.txt")
    env["MIGSAFE_PATH"] = "."
    env["MIGSAFE_FAIL_ON"] = "high,critical"
    env["MIGSAFE_DSN"] = ""
    env.update(env_updates)
    return subprocess.run(
        ["bash", "-c", _check_run_body()],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_run_scripts_do_not_interpolate_expressions():
    text = ACTION.read_text(encoding="utf-8")
    bodies = _run_bodies(text)
    assert [body.strip() for body in bodies] == [
        'pip install "$GITHUB_ACTION_PATH"',
        "pip install 'psycopg[binary]'",
        'python "$GITHUB_ACTION_PATH/scripts/action_check.py"',
    ]
    for body in bodies:
        assert "${{" not in body
        assert "inputs." not in body
        assert "eval" not in body
        assert "bash -c" not in body
    assert "pip install \"$GITHUB_ACTION_PATH\"" in text
    assert "pip install 'psycopg[binary]'" in text
    assert text.count("${{ inputs.path }}") == 1
    assert text.count("${{ inputs.fail-on }}") == 1
    assert text.count("${{ inputs.dsn }}") == 1
    for line in text.splitlines():
        if "${{ inputs." in line:
            assert re.match(
                r"\s+MIGSAFE_[A-Z0-9_]+: \$\{{\s*inputs\.(path|fail-on|dsn)\s*\}\}\s*$",
                line,
            )


def test_action_source_does_not_evaluate_a_shell():
    source = SCRIPT.read_text(encoding="utf-8")
    assert "os.execvp" in source
    assert "shell=True" not in source
    assert "os.system" not in source
    assert "subprocess" not in source
    assert "eval(" not in source
    assert "exec(" not in source


def test_marketplace_metadata_and_readme_ref():
    text = ACTION.read_text(encoding="utf-8")
    assert re.search(r"^name:\s*migsafe\s*$", text, re.M)
    description = re.search(r"^description:\s*(\S.*)$", text, re.M)
    assert description and len(description.group(1).strip()) >= 20
    assert re.search(r"^author:\s*\S", text, re.M)
    assert re.search(r"^\s+icon:\s*database\s*$", text, re.M)
    assert re.search(r"^\s+color:\s*red\s*$", text, re.M)
    assert "using: composite" in text
    readme = README.read_text(encoding="utf-8")
    assert "uses: hamarshehmhmd/migsafe@v0.1.1" in readme
    assert "v0.1.1` is not tagged yet" in readme
    assert "fail-on: high,critical" in readme
    assert "path: ." in readme
    assert "dsn:" in readme
    assert "AGPL-3.0-or-later" in readme
    assert "Commercial licenses" in readme
    assert __version__ == "0.1.1"


@pytest.mark.parametrize(
    ("path", "fail_on", "dsn", "expected_tail"),
    [
        (
            ".",
            "high,critical",
            "",
            [".", "--fail-on", "high,critical", "--format", "annotations", "--color", "never"],
        ),
        (
            "examples/safe examples/dangerous",
            "high,critical",
            None,
            [
                "examples/safe",
                "examples/dangerous",
                "--fail-on",
                "high,critical",
                "--format",
                "annotations",
                "--color",
                "never",
            ],
        ),
        (
            "  examples/safe\texamples/dangerous  ",
            " HIGH, critical ",
            "",
            [
                "examples/safe",
                "examples/dangerous",
                "--fail-on",
                " HIGH, critical ",
                "--format",
                "annotations",
                "--color",
                "never",
            ],
        ),
        (
            "./examples/safe",
            "info,low,medium,high,critical",
            "",
            [
                "./examples/safe",
                "--fail-on",
                "info,low,medium,high,critical",
                "--format",
                "annotations",
                "--color",
                "never",
            ],
        ),
        (
            "C:/migrations",
            "medium",
            "",
            ["C:/migrations", "--fail-on", "medium", "--format", "annotations", "--color", "never"],
        ),
        (
            "migrations\\001.sql",
            "high,",
            "",
            ["migrations\\001.sql", "--fail-on", "high,", "--format", "annotations", "--color", "never"],
        ),
    ],
)
def test_normal_inputs_build_literal_argv(path, fail_on, dsn, expected_tail):
    command = action_check.build_check_command(path, fail_on, dsn)
    assert command[0:2] == ["migsafe", "check"]
    assert command[2:] == expected_tail
    assert all(isinstance(part, str) for part in command)


def test_blank_path_and_fail_on_use_cli_defaults():
    command = action_check.build_check_command(" \t\n ", " , ", "  ")
    assert command == [
        "migsafe",
        "check",
        ".",
        "--fail-on",
        "high,critical",
        "--format",
        "annotations",
        "--color",
        "never",
    ]
    assert action_check.build_check_command(None, None, None)[2:5] == [
        ".",
        "--fail-on",
        "high,critical",
    ]


def test_newline_is_a_path_separator_not_a_command():
    command = action_check.build_check_command(
        "examples/safe\nexamples/dangerous",
        "critical",
        None,
    )
    assert command[2:4] == ["examples/safe", "examples/dangerous"]


def test_unicode_path_and_tab_separated_severities_stay_literal():
    command = action_check.build_check_command("migraciones/año", "high,\tcritical", None)
    assert command[2] == "migraciones/año"
    assert command[4] == "high,\tcritical"


def test_leading_tilde_expands_without_a_shell(monkeypatch, tmp_path: Path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    command = action_check.build_check_command("~/migrations", "high", None)
    assert command[2] == str(tmp_path / "migrations")
    assert action_check.build_check_command("~", "high", None)[2] == str(tmp_path)


def test_dsn_punctuation_stays_one_argument():
    dsn = """postgresql://user:p'a"ss;w$ord$(id)@localhost/db?sslmode=require"""
    command = action_check.build_check_command("examples/safe", "high,critical", dsn)
    assert command[-2:] == ["--dsn", dsn]
    spaced = "dbname=my db host=localhost"
    assert action_check.build_check_command(".", "low", spaced)[-1] == spaced


@pytest.mark.parametrize(
    "path",
    [
        ". ; touch {marker}",
        ".;touch {marker}",
        "$(touch {marker})",
        "`touch {marker}`",
        ". && touch {marker}",
        ". || touch {marker}",
        ". | touch {marker}",
        "examples/safe > {marker}",
        "examples/safe < {marker}",
        "--fail-on",
        "--version",
        "-rf",
        "*",
        "examples/*",
        "foo[0].sql",
        "a'b",
        'a"b',
        "a#b",
        "a!b",
        "examples/safe\n; touch {marker}",
        "examples/safe;touch {marker}",
        "'; touch {marker} #",
    ],
)
def test_malicious_path_is_rejected(path: str, tmp_path: Path):
    marker = tmp_path / "pwned"
    payload = path.format(marker=marker)
    with pytest.raises(action_check.ActionInputError):
        action_check.build_check_command(payload, "high,critical", "")
    proc = _run_action(
        tmp_path,
        {"MIGSAFE_PATH": payload, "MIGSAFE_FAIL_ON": "high,critical", "MIGSAFE_DSN": ""},
    )
    assert proc.returncode == 2
    assert "migsafe action:" in proc.stderr
    assert not marker.exists()
    assert not (tmp_path / "argv.txt").exists()


@pytest.mark.parametrize(
    "fail_on",
    [
        'high"; touch {marker} #',
        "high,critical; touch {marker}",
        "high && touch {marker}",
        "$(touch {marker})",
        "`touch {marker}`",
        "high|touch {marker}",
        "critical`touch {marker}`",
        "high\n; touch {marker}",
        "none",
        "high,bogus",
        "high critical",
    ],
)
def test_malicious_fail_on_is_rejected(fail_on: str, tmp_path: Path):
    marker = tmp_path / "pwned"
    payload = fail_on.format(marker=marker)
    with pytest.raises(action_check.ActionInputError):
        action_check.build_check_command(".", payload, "")
    proc = _run_action(
        tmp_path,
        {"MIGSAFE_PATH": ".", "MIGSAFE_FAIL_ON": payload, "MIGSAFE_DSN": ""},
    )
    assert proc.returncode == 2
    assert not marker.exists()
    assert not (tmp_path / "argv.txt").exists()


def test_dsn_metacharacters_do_not_execute_and_stay_one_argv(tmp_path: Path):
    marker = tmp_path / "pwned"
    dsn = f"postgresql://user:p@ss;word$(touch {marker})@localhost:5432/db"
    proc = _run_action(
        tmp_path,
        {
            "MIGSAFE_PATH": "examples/safe",
            "MIGSAFE_FAIL_ON": "high,critical",
            "MIGSAFE_DSN": dsn,
        },
    )
    assert proc.returncode == 0, proc.stderr
    assert not marker.exists()
    recorded = (tmp_path / "argv.txt").read_text(encoding="utf-8").splitlines()
    assert recorded[recorded.index("--dsn") + 1] == dsn
    assert recorded[:1] == ["check"]


def test_dsn_control_characters_are_rejected(tmp_path: Path):
    marker = tmp_path / "pwned"
    proc = _run_action(
        tmp_path,
        {"MIGSAFE_DSN": f"postgresql://localhost/db\n; touch {marker}"},
    )
    assert proc.returncode == 2
    assert not marker.exists()
    assert not (tmp_path / "argv.txt").exists()


def test_stub_receives_normal_multi_path_argv(tmp_path: Path):
    proc = _run_action(
        tmp_path,
        {
            "MIGSAFE_PATH": "examples/safe examples/dangerous",
            "MIGSAFE_FAIL_ON": "high, critical",
            "MIGSAFE_DSN": "postgresql://localhost/migsafe",
        },
    )
    assert proc.returncode == 0, proc.stderr
    recorded = (tmp_path / "argv.txt").read_text(encoding="utf-8").splitlines()
    assert recorded == [
        "check",
        "examples/safe",
        "examples/dangerous",
        "--fail-on",
        "high, critical",
        "--format",
        "annotations",
        "--color",
        "never",
        "--dsn",
        "postgresql://localhost/migsafe",
    ]


def test_missing_migsafe_exits_127(tmp_path: Path):
    bash = shutil.which("bash")
    if bash is None or os.name != "posix":
        pytest.skip("composite action run step uses bash")
    bin_dir = tmp_path / "bin"
    _python_on_path(bin_dir)
    env = os.environ.copy()
    env["PATH"] = str(bin_dir)
    env["GITHUB_ACTION_PATH"] = str(ROOT)
    env["MIGSAFE_PATH"] = "examples/safe"
    env["MIGSAFE_FAIL_ON"] = "high,critical"
    env["MIGSAFE_DSN"] = ""
    proc = subprocess.run(
        [bash, "-c", _check_run_body()],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 127
    assert "could not run migsafe" in proc.stderr


def test_safe_scan_passes_and_dangerous_scan_honors_fail_on(tmp_path: Path):
    safe = _run_action(
        tmp_path / "safe",
        {"MIGSAFE_PATH": str(SAFE), "MIGSAFE_FAIL_ON": "high,critical", "MIGSAFE_DSN": ""},
        real=True,
    )
    assert safe.returncode == 0, safe.stderr
    assert safe.stdout == ""

    danger = _run_action(
        tmp_path / "danger",
        {"MIGSAFE_PATH": str(DANGER), "MIGSAFE_FAIL_ON": " CRITICAL ", "MIGSAFE_DSN": ""},
        real=True,
    )
    assert danger.returncode == 1
    assert "::error" in danger.stdout

    info_only = _run_action(
        tmp_path / "info",
        {"MIGSAFE_PATH": str(DANGER), "MIGSAFE_FAIL_ON": "info", "MIGSAFE_DSN": ""},
        real=True,
    )
    assert info_only.returncode == 0

    both = _run_action(
        tmp_path / "both",
        {
            "MIGSAFE_PATH": f"{SAFE} {DANGER}",
            "MIGSAFE_FAIL_ON": "high,critical",
            "MIGSAFE_DSN": "",
        },
        real=True,
    )
    assert both.returncode == 1


def test_glob_is_not_expanded(tmp_path: Path):
    (tmp_path / "present.sql").write_text("SELECT 1;\n", encoding="utf-8")
    proc = _run_action(tmp_path, {"MIGSAFE_PATH": "*"})
    assert proc.returncode == 2
    assert not (tmp_path / "argv.txt").exists()
    assert "present.sql" not in proc.stderr
    assert "present.sql" not in proc.stdout
