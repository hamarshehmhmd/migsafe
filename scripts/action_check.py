#!/usr/bin/env python3
"""Run ``migsafe check`` for the composite action.

GitHub Actions pastes ``${{ }}`` into a ``run:`` script before bash parses
it, so action inputs must not appear there. The workflow passes ``path``,
``fail-on``, and ``dsn`` in the environment. This process turns them into
one argv and replaces itself with ``migsafe``. It does not start a shell.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import List, Optional

SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
DEFAULT_FAIL_ON = "high,critical"
# Characters the shell would interpret if an input were pasted into a script.
# Backslash is allowed so Windows paths remain usable as single argv elements.
_SHELL_META = frozenset("$`;|&<>(){}[]!#*?'\"")


class ActionInputError(Exception):
    """An action input cannot be passed to the CLI safely."""


def _has_control(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _validate_path_token(token: str) -> None:
    if token.startswith("-"):
        raise ActionInputError(
            f"path must not start with '-': {token}"
        )
    if _has_control(token) or "\x00" in token:
        raise ActionInputError("path contains control characters")
    if any(ch in _SHELL_META for ch in token):
        raise ActionInputError(
            f"path contains a shell metacharacter: {token}"
        )


def _expand_leading_tilde(token: str) -> str:
    # The previous unquoted run script let bash expand a leading tilde,
    # including ``~user``. ``Path.expanduser`` does that without a shell.
    if token.startswith("~"):
        return str(Path(token).expanduser())
    return token


def split_paths(raw: Optional[str]) -> List[str]:
    """Split the space-separated ``path`` input into positional arguments.

    Empty input scans ``.``, matching ``migsafe check`` with no paths.
    Whitespace separates paths. Globs are not expanded.
    """
    if raw is None:
        return ["."]
    if "\x00" in raw:
        raise ActionInputError("path contains NUL")
    if not raw.strip():
        return ["."]
    tokens = raw.split()
    if not tokens:
        return ["."]
    paths: List[str] = []
    for token in tokens:
        _validate_path_token(token)
        paths.append(_expand_leading_tilde(token))
    return paths


def normalize_fail_on(raw: Optional[str]) -> str:
    """Return the ``--fail-on`` value, or the default when it is blank.

    The original text is preserved when every comma-separated token is a
    known severity, so ``HIGH, critical`` still reaches the CLI unchanged.
    """
    if raw is None:
        return DEFAULT_FAIL_ON
    # Tab is whitespace the CLI already strips. Every other control character
    # is rejected so a newline cannot hide a second statement.
    if any((ord(ch) < 32 and ch != "\t") or ord(ch) == 127 for ch in raw) or "\x00" in raw:
        raise ActionInputError("fail-on contains control characters")
    if not raw.strip(" \t,"):
        return DEFAULT_FAIL_ON
    for part in raw.split(","):
        token = part.strip(" \t")
        if not token:
            continue
        if token.lower() not in SEVERITIES:
            raise ActionInputError(
                "invalid fail-on severity: "
                f"{token} (allowed: info, low, medium, high, critical)"
            )
    return raw


def dsn_argument(raw: Optional[str]) -> Optional[str]:
    """Return the DSN as one argument, or None when it is blank.

    Connection strings keep punctuation such as quotes, ``$``, and ``;``.
    They are never formatted into a shell command.
    """
    if raw is None or not raw.strip():
        return None
    if _has_control(raw) or "\x00" in raw:
        raise ActionInputError("dsn contains control characters")
    return raw


def build_check_command(
    path: Optional[str] = None,
    fail_on: Optional[str] = None,
    dsn: Optional[str] = None,
) -> List[str]:
    """Argv for the action's scan, with no shell metacharacters evaluated."""
    command = [
        "migsafe",
        "check",
        *split_paths(path),
        "--fail-on",
        normalize_fail_on(fail_on),
        "--format",
        "annotations",
        "--color",
        "never",
    ]
    dsn_value = dsn_argument(dsn)
    if dsn_value is not None:
        command.extend(["--dsn", dsn_value])
    return command


def main() -> int:
    try:
        command = build_check_command(
            os.environ.get("MIGSAFE_PATH", "."),
            os.environ.get("MIGSAFE_FAIL_ON", DEFAULT_FAIL_ON),
            os.environ.get("MIGSAFE_DSN", ""),
        )
    except ActionInputError as exc:
        print(f"migsafe action: {exc}", file=sys.stderr)
        return 2
    try:
        os.execvp(command[0], command)
    except OSError as exc:
        print(f"migsafe action: could not run migsafe: {exc}", file=sys.stderr)
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
