"""Find SQL migration files in common project layouts."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, List, Sequence

# Globs relative to a root. Matched with Path.rglob / fnmatch-style ends.
DEFAULT_GLOBS = (
    "**/migrations/**/*.sql",
    "**/db/migrate/**/*.sql",
    "**/db/migrations/**/*.sql",
    "**/supabase/migrations/**/*.sql",
    "**/prisma/migrations/**/migration.sql",
    "**/flyway/**/*.sql",
    "**/goose/**/*.sql",
    "**/dbmate/**/*.sql",
    "**/liquibase/**/*.sql",
    "**/alembic/versions/*.sql",
    "**/sql/migrations/**/*.sql",
)

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".tox", ".venv", "venv", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build",
    ".eggs", "egg-info",
}


def _match_glob(path: Path, root: Path, pattern: str) -> bool:
    """Simple ** glob match against path relative to root."""
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    parts = pattern.split("/")
    return _match_parts(rel.split("/"), parts)


def _match_parts(path_parts: List[str], pat_parts: Sequence[str]) -> bool:
    if not pat_parts:
        return not path_parts
    if pat_parts[0] == "**":
        # eat zero or more
        for i in range(len(path_parts) + 1):
            if _match_parts(path_parts[i:], pat_parts[1:]):
                return True
        return False
    if not path_parts:
        return False
    import fnmatch
    if fnmatch.fnmatch(path_parts[0], pat_parts[0]):
        return _match_parts(path_parts[1:], pat_parts[1:])
    return False


def iter_files(paths: Sequence[str], globs: Sequence[str] = DEFAULT_GLOBS) -> List[Path]:
    """Return sorted unique .sql migration files under the given paths."""
    found: set = set()
    for raw in paths:
        p = Path(raw).resolve()
        if p.is_file():
            if p.suffix.lower() == ".sql" or p.name.endswith(".sql"):
                found.add(p)
            continue
        if not p.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(p):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
            for name in filenames:
                fp = Path(dirpath) / name
                if fp.suffix.lower() != ".sql":
                    continue
                # always include anything under a migrations-ish folder, or matching globs
                rel_parts = Path(dirpath).relative_to(p).parts if Path(dirpath) != p else ()
                under_mig = any(
                    part in {"migrations", "migrate", "alembic", "flyway", "goose", "dbmate", "liquibase"}
                    or part == "versions" and "alembic" in rel_parts
                    for part in Path(dirpath).parts
                )
                if under_mig or any(_match_glob(fp, p, g) for g in globs):
                    found.add(fp.resolve())
                elif name == "migration.sql":  # prisma
                    found.add(fp.resolve())
    return sorted(found)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")
