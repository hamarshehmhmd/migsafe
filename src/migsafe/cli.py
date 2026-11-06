"""migsafe command line."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from . import live as livemod
from . import report
from . import scan as scanmod
from .rules import get_rule, list_rules, suggest_rewrite, split_statements

EPILOG = "docs: https://github.com/hamarshehmhmd/migsafe"


def _color_enabled(mode: str) -> bool:
    if mode == "always":
        return True
    if mode == "never":
        return False
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def cmd_rules(args) -> int:
    color = _color_enabled(args.color)
    if args.json:
        payload = [
            {
                "id": r.id,
                "name": r.name,
                "severity": r.severity,
                "why": r.why,
                "rewrite": r.rewrite,
            }
            for r in list_rules()
        ]
        print(json.dumps(payload, indent=2))
    else:
        print(report.format_rules(color=color), end="")
    return 0


def cmd_check(args) -> int:
    paths = args.paths or ["."]
    findings = scanmod.scan_paths(paths)
    if args.dsn:
        stats = livemod.fetch_table_stats(args.dsn)
        findings = livemod.enrich(
            findings,
            stats,
            large_bytes=args.large_bytes,
            large_rows=args.large_rows,
        )
    fail_on = [s.strip() for s in args.fail_on.split(",") if s.strip()]
    color = _color_enabled(args.color)
    if args.format == "json":
        print(report.format_json(findings), end="")
    elif args.format == "annotations":
        print(report.format_annotations(findings), end="")
        if findings:
            print(report.summary_line(findings), file=sys.stderr)
    else:
        print(report.format_findings(findings, color=color), end="")
        print(report.summary_line(findings))
    return 1 if report.should_fail(findings, fail_on) else 0


def cmd_rewrite(args) -> int:
    path = Path(args.file)
    if not path.is_file():
        print(f"migsafe: not a file: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    color = _color_enabled(args.color)
    any_hit = False
    for line, stmt in split_statements(text):
        hits = suggest_rewrite(stmt)
        if not hits:
            continue
        any_hit = True
        compact = " ".join(stmt.split())
        print(f"# {path}:{line}")
        print(f"# original: {compact[:200]}")
        for rule, hint in hits:
            print(f"# {rule.id} ({rule.severity}): {rule.name}")
            print(f"-- suggested approach:")
            print(hint)
            print()
    if not any_hit:
        print(f"migsafe: no rewrite suggestions for {path}")
        return 0
    return 0


def cmd_version(_args) -> int:
    print(f"migsafe {__version__}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="migsafe",
        description="Scan Postgres migration SQL for lock-heavy / outage-prone patterns.",
        epilog=EPILOG,
    )
    p.add_argument("--version", action="store_true", help="print version and exit")

    sub = p.add_subparsers(dest="cmd")

    def _color(sp):
        sp.add_argument("--color", choices=["auto", "always", "never"], default=None)

    c = sub.add_parser("check", help="scan migrations; exit 1 on high/critical findings")
    _color(c)
    c.add_argument("paths", nargs="*", help="files or directories (default: .)")
    c.add_argument(
        "--fail-on",
        default="high,critical",
        help="comma severities that fail the run (default: high,critical)",
    )
    c.add_argument("--format", choices=["text", "json", "annotations"], default="text")
    c.add_argument("--dsn", help="optional postgres DSN to enrich with table sizes")
    c.add_argument("--large-bytes", type=int, default=livemod.DEFAULT_BYTES)
    c.add_argument("--large-rows", type=int, default=livemod.DEFAULT_ROWS)
    c.set_defaults(func=cmd_check)

    r = sub.add_parser("rules", help="list detection rules")
    _color(r)
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_rules)

    rw = sub.add_parser("rewrite", help="print safer-SQL hints for a migration file")
    _color(rw)
    rw.add_argument("file", help="SQL migration file")
    rw.set_defaults(func=cmd_rewrite)

    v = sub.add_parser("version", help="print version")
    v.set_defaults(func=cmd_version)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--version", "-V"):
        print(f"migsafe {__version__}")
        return 0
    # Peel global flags that may appear before or after the subcommand.
    color = "auto"
    cleaned: List[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--version":
            print(f"migsafe {__version__}")
            return 0
        if a == "--color" and i + 1 < len(argv):
            color = argv[i + 1]
            i += 2
            continue
        if a.startswith("--color="):
            color = a.split("=", 1)[1]
            i += 1
            continue
        cleaned.append(a)
        i += 1
    parser = build_parser()
    args = parser.parse_args(cleaned)
    if getattr(args, "version", False) and not getattr(args, "cmd", None):
        print(f"migsafe {__version__}")
        return 0
    if not getattr(args, "cmd", None):
        parser.print_help()
        return 2
    if getattr(args, "color", None) in (None, "auto"):
        # keep peeled global color if subcommand left default
        if color != "auto" or args.color is None:
            args.color = color
    if args.color is None:
        args.color = "auto"
    return args.func(args)



if __name__ == "__main__":
    raise SystemExit(main())
