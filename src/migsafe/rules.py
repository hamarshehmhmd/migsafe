"""Dangerous Postgres DDL patterns and safe-rewrite hints."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Pattern, Tuple

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    why: str
    rewrite: str
    pattern: Pattern[str]
    # optional: capture group that holds a table/index name for live enrichment
    table_group: Optional[int] = None
    # bump severity when table is "large" (live check)
    large_bump: Optional[str] = None


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    statement: str
    why: str
    rewrite: str
    table: Optional[str] = None
    table_bytes: Optional[int] = None
    table_est_rows: Optional[int] = None

    def as_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "statement": self.statement,
            "why": self.why,
            "rewrite": self.rewrite,
        }
        if self.table:
            d["table"] = self.table
        if self.table_bytes is not None:
            d["table_bytes"] = self.table_bytes
        if self.table_est_rows is not None:
            d["table_est_rows"] = self.table_est_rows
        return d


def _rx(pat: str, flags: int = re.IGNORECASE | re.DOTALL) -> Pattern[str]:
    return re.compile(pat, flags)


# Statement-level rules. Patterns operate on a single SQL statement (comments stripped).
RULES: List[Rule] = [
    Rule(
        id="MS001",
        name="add-column-volatile-default",
        severity="critical",
        why=(
            "ADD COLUMN with a non-constant DEFAULT rewrites the whole table on Postgres < 11 "
            "and still takes AccessExclusiveLock while evaluating a volatile expression "
            "(now(), random(), nextval, …) on every row."
        ),
        rewrite=(
            "Split into: ADD COLUMN col TYPE; then UPDATE in batches; then "
            "ALTER COLUMN col SET DEFAULT <expr>; SET NOT NULL (or add a CHECK … NOT VALID + VALIDATE)."
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bADD\s+COLUMN\s+[\w.\"]+\s+[\w\(\),\s]+"
            r"\bDEFAULT\s+(?:now\s*\(|CURRENT_TIMESTAMP|CURRENT_DATE|CURRENT_TIME|"
            r"clock_timestamp\s*\(|statement_timestamp\s*\(|random\s*\(|"
            r"nextval\s*\(|uuid_generate|gen_random)"
        ),
        table_group=1,
        large_bump="critical",
    ),
    Rule(
        id="MS002",
        name="add-column-not-null-no-default",
        severity="high",
        why=(
            "ADD COLUMN … NOT NULL without a DEFAULT fails on non-empty tables and, "
            "when combined with a DEFAULT that forces a rewrite, locks the table."
        ),
        rewrite=(
            "ADD COLUMN col TYPE NULL; backfill; SET DEFAULT; then SET NOT NULL, "
            "or ADD CONSTRAINT … CHECK (col IS NOT NULL) NOT VALID; VALIDATE CONSTRAINT."
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bADD\s+COLUMN\s+(?!IF\s+NOT\s+EXISTS)[\w.\"]+\s+"
            r"(?:(?!\bDEFAULT\b)[\w\(\),\s\"'])+\bNOT\s+NULL\b"
            r"(?!\s+DEFAULT)"
        ),
        table_group=1,
        large_bump="critical",
    ),
    Rule(
        id="MS003",
        name="create-index-not-concurrently",
        severity="high",
        why=(
            "CREATE INDEX (without CONCURRENTLY) takes ShareLock and blocks writes "
            "for the entire build. On large tables this is a production outage."
        ),
        rewrite="CREATE INDEX CONCURRENTLY …; (cannot run inside a transaction / some migration runners).",
        pattern=_rx(
            r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)(?:IF\s+NOT\s+EXISTS\s+)?"
            r"(?P<index>[\w.\"]+)\s+ON\s+(?P<table>[\w.\"]+)"
        ),
        table_group=2,
        large_bump="critical",
    ),
    Rule(
        id="MS004",
        name="drop-index-not-concurrently",
        severity="medium",
        why="DROP INDEX without CONCURRENTLY takes an AccessExclusiveLock.",
        rewrite="DROP INDEX CONCURRENTLY …;",
        pattern=_rx(
            r"\bDROP\s+INDEX\s+(?!CONCURRENTLY\b)(?:IF\s+EXISTS\s+)?(?P<index>[\w.\"]+)"
        ),
        table_group=1,
        large_bump="high",
    ),
    Rule(
        id="MS005",
        name="alter-column-type",
        severity="critical",
        why=(
            "ALTER COLUMN … TYPE usually rewrites the table (AccessExclusiveLock). "
            "Safe only for binary-compatible casts (e.g. varchar(n)→text) on recent Postgres."
        ),
        rewrite=(
            "Add a new column, backfill in batches, dual-write, flip reads, drop the old column. "
            "Or use a CHECK + view swap pattern."
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bALTER\s+COLUMN\s+[\w.\"]+\s+(?:SET\s+DATA\s+)?TYPE\b"
        ),
        table_group=1,
        large_bump="critical",
    ),
    Rule(
        id="MS006",
        name="set-not-null-without-validate",
        severity="high",
        why=(
            "SET NOT NULL scans the whole table under AccessExclusiveLock. "
            "Prefer a NOT VALID CHECK + VALIDATE, then SET NOT NULL (PG 12+ can skip the scan)."
        ),
        rewrite=(
            "ALTER TABLE t ADD CONSTRAINT t_col_not_null CHECK (col IS NOT NULL) NOT VALID; "
            "ALTER TABLE t VALIDATE CONSTRAINT t_col_not_null; "
            "ALTER TABLE t ALTER COLUMN col SET NOT NULL; DROP CONSTRAINT …;"
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bALTER\s+COLUMN\s+[\w.\"]+\s+SET\s+NOT\s+NULL\b"
        ),
        table_group=1,
        large_bump="critical",
    ),
    Rule(
        id="MS007",
        name="add-fk-or-check-without-not-valid",
        severity="high",
        why=(
            "ADD CONSTRAINT FOREIGN KEY / CHECK without NOT VALID validates immediately "
            "under ShareRowExclusiveLock (FK) or AccessExclusiveLock (some CHECKs), "
            "scanning the whole table."
        ),
        rewrite=(
            "ADD CONSTRAINT … NOT VALID; then VALIDATE CONSTRAINT … in a separate migration "
            "(VALIDATE takes a weaker lock and can run online)."
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bADD\s+(?:CONSTRAINT\s+[\w.\"]+\s+)?"
            r"(?:FOREIGN\s+KEY|CHECK)\b(?![\s\S]*\bNOT\s+VALID\b)"
        ),
        table_group=1,
        large_bump="critical",
    ),
    Rule(
        id="MS008",
        name="drop-column",
        severity="medium",
        why=(
            "DROP COLUMN takes AccessExclusiveLock and can break running app versions "
            "that still SELECT * / reference the column. Prefer a multi-deploy expand/contract."
        ),
        rewrite=(
            "Stop reading/writing the column in app code first; deploy; then DROP COLUMN "
            "in a later migration. Consider soft-deprecation with a view."
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bDROP\s+COLUMN\s+(?:IF\s+EXISTS\s+)?[\w.\"]+"
        ),
        table_group=1,
        large_bump="high",
    ),
    Rule(
        id="MS009",
        name="rename-column-or-table",
        severity="medium",
        why=(
            "RENAME COLUMN / RENAME TABLE takes AccessExclusiveLock and breaks any "
            "in-flight queries / ORM mappings still using the old name (app downtime risk)."
        ),
        rewrite=(
            "Expand/contract: add the new name, dual-write, flip reads, drop the old name "
            "across multiple deploys. Avoid rename during peak traffic."
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bRENAME\s+(?:COLUMN\s+[\w.\"]+\s+TO\s+[\w.\"]+|TO\s+[\w.\"]+)"
        ),
        table_group=1,
        large_bump="high",
    ),
    Rule(
        id="MS010",
        name="truncate-or-unscoped-delete",
        severity="critical",
        why=(
            "TRUNCATE / DELETE without WHERE in a migration destroys data and takes "
            "strong locks. Almost never belongs in a schema migration."
        ),
        rewrite="Move destructive data ops to a deliberate, reviewed data migration with WHERE + batching.",
        pattern=_rx(
            r"(?:\bTRUNCATE\s+(?:TABLE\s+)?(?P<table>[\w.\"]+)"
            r"|\bDELETE\s+FROM\s+(?P<table2>[\w.\"]+)\s*(?:;|$))"
        ),
        table_group=1,
        large_bump="critical",
    ),
    Rule(
        id="MS011",
        name="vacuum-full-or-reindex",
        severity="critical",
        why=(
            "VACUUM FULL and REINDEX (without CONCURRENTLY) rewrite the relation under "
            "AccessExclusiveLock — a guaranteed outage on busy tables."
        ),
        rewrite="Prefer VACUUM (not FULL); REINDEX INDEX CONCURRENTLY …; or pg_repack offline.",
        pattern=_rx(
            r"(?:\bVACUUM\s+FULL\b|\bREINDEX\s+(?!.*\bCONCURRENTLY\b)(?:TABLE|INDEX|DATABASE)\b)"
        ),
        table_group=None,
        large_bump="critical",
    ),
    Rule(
        id="MS012",
        name="create-index-expression-not-concurrently",
        severity="high",
        why=(
            "CREATE INDEX on an expression (e.g. lower(email), (data->>'k')) without "
            "CONCURRENTLY is especially expensive: expression eval + ShareLock."
        ),
        rewrite="CREATE INDEX CONCURRENTLY … ON t (lower(email)); outside a transaction.",
        pattern=_rx(
            r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)(?:IF\s+NOT\s+EXISTS\s+)?"
            r"[\w.\"]+\s+ON\s+(?P<table>[\w.\"]+)\s*\([^;]*\("
        ),
        table_group=1,
        large_bump="critical",
    ),
    Rule(
        id="MS013",
        name="add-column-constant-default",
        severity="medium",
        why=(
            "ADD COLUMN … DEFAULT <constant> is instant on Postgres ≥ 11 (metadata only), "
            "but still rewrites the table on older majors. Flag so you confirm the server version."
        ),
        rewrite=(
            "On PG ≥ 11 this is usually fine. On older PG: ADD COLUMN nullable, UPDATE in batches, "
            "then SET DEFAULT / SET NOT NULL."
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bADD\s+COLUMN\s+[\w.\"]+\s+[\w\(\),\s]+"
            r"\bDEFAULT\s+(?!now\s*\(|CURRENT_|clock_timestamp|statement_timestamp|"
            r"random\s*\(|nextval\s*\(|uuid_generate|gen_random)"
            r"(?:'[^']*'|\d+(?:\.\d+)?|TRUE|FALSE|NULL)\b"
        ),
        table_group=1,
        large_bump="high",
    ),
    Rule(
        id="MS014",
        name="add-primary-key-or-unique",
        severity="high",
        why=(
            "ADD PRIMARY KEY / ADD UNIQUE builds an index under a strong lock unless "
            "you create a UNIQUE INDEX CONCURRENTLY first and attach it."
        ),
        rewrite=(
            "CREATE UNIQUE INDEX CONCURRENTLY …; then "
            "ALTER TABLE t ADD CONSTRAINT … PRIMARY KEY / UNIQUE USING INDEX …;"
        ),
        pattern=_rx(
            r"\bALTER\s+TABLE\s+(?:ONLY\s+)?(?P<table>[\w.\"]+)\s+.*"
            r"\bADD\s+(?:CONSTRAINT\s+[\w.\"]+\s+)?(?:PRIMARY\s+KEY|UNIQUE)\b"
            r"(?![\s\S]*\bUSING\s+INDEX\b)"
        ),
        table_group=1,
        large_bump="critical",
    ),
]


def list_rules() -> List[Rule]:
    return list(RULES)


def get_rule(rule_id: str) -> Optional[Rule]:
    rid = rule_id.upper()
    for r in RULES:
        if r.id == rid or r.name == rule_id:
            return r
    return None


def _strip_sql_comments(sql: str) -> str:
    """Remove -- line comments and /* */ block comments, keep newlines for line nums."""
    out: List[str] = []
    i, n = 0, len(sql)
    while i < n:
        if sql[i:i + 2] == "--":
            while i < n and sql[i] != "\n":
                i += 1
            continue
        if sql[i:i + 2] == "/*":
            end = sql.find("*/", i + 2)
            if end < 0:
                # swallow rest but keep newlines
                chunk = sql[i:]
                out.append("".join("\n" if c == "\n" else " " for c in chunk))
                break
            chunk = sql[i:end + 2]
            out.append("".join("\n" if c == "\n" else " " for c in chunk))
            i = end + 2
            continue
        if sql[i] in ("'", '"'):
            q = sql[i]
            out.append(q)
            i += 1
            while i < n:
                c = sql[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(sql[i + 1])
                    i += 2
                    continue
                if c == q:
                    i += 1
                    break
                i += 1
            continue
        out.append(sql[i])
        i += 1
    return "".join(out)


def split_statements(sql: str) -> List[Tuple[int, str]]:
    """Return (1-based start line, statement text) pairs. Dollar-quotes handled lightly."""
    cleaned = _strip_sql_comments(sql)
    stmts: List[Tuple[int, str]] = []
    buf: List[str] = []
    start_line = 1
    line = 1
    i, n = 0, len(cleaned)
    in_dollar: Optional[str] = None
    in_single = False

    def flush():
        nonlocal buf, start_line
        text = "".join(buf).strip()
        if text:
            stmts.append((start_line, text))
        buf = []

    while i < n:
        ch = cleaned[i]
        if ch == "\n":
            line += 1
        if in_dollar:
            if cleaned.startswith(in_dollar, i):
                buf.append(in_dollar)
                i += len(in_dollar)
                in_dollar = None
                continue
            buf.append(ch)
            i += 1
            continue
        if in_single:
            buf.append(ch)
            if ch == "'" and cleaned[i:i + 2] != "''":
                in_single = False
            elif ch == "'" and cleaned[i:i + 2] == "''":
                buf.append("'")
                i += 2
                continue
            i += 1
            continue
        if ch == "'":
            in_single = True
            if not buf:
                start_line = line
            buf.append(ch)
            i += 1
            continue
        if ch == "$":
            m = re.match(r"\$[A-Za-z0-9_]*\$", cleaned[i:])
            if m:
                in_dollar = m.group(0)
                if not buf:
                    start_line = line
                buf.append(in_dollar)
                i += len(in_dollar)
                continue
        if ch == ";":
            if not buf:
                start_line = line
            buf.append(ch)
            flush()
            i += 1
            # skip whitespace to next stmt start
            while i < n and cleaned[i] in " \t\r\n":
                if cleaned[i] == "\n":
                    line += 1
                i += 1
            start_line = line
            continue
        if not buf and ch in " \t\r\n":
            i += 1
            continue
        if not buf:
            start_line = line
        buf.append(ch)
        i += 1
    flush()
    return stmts


def _table_from_match(rule: Rule, m: re.Match) -> Optional[str]:
    if rule.table_group is None:
        # try named groups
        gd = m.groupdict()
        for key in ("table", "table2"):
            if gd.get(key):
                return gd[key].strip().strip('"')
        return None
    try:
        val = m.group(rule.table_group)
    except IndexError:
        val = None
    if not val:
        gd = m.groupdict()
        val = gd.get("table") or gd.get("table2")
    if not val:
        return None
    return val.strip().strip('"')


def match_statement(stmt: str, file: str, line: int) -> List[Finding]:
    findings: List[Finding] = []
    # normalize whitespace for matching but keep original for display
    compact = re.sub(r"\s+", " ", stmt).strip()
    if not compact or compact.startswith("\\"):  # psql meta
        return findings
    seen = set()
    for rule in RULES:
        m = rule.pattern.search(stmt)
        if not m:
            continue
        # MS012 is a specialization of MS003 — keep both, but if MS012 hits skip duplicate
        # display of MS003 for the same statement? Keep both for clarity; tests expect both ok.
        key = (rule.id, line)
        if key in seen:
            continue
        seen.add(key)
        table = _table_from_match(rule, m)
        findings.append(
            Finding(
                rule_id=rule.id,
                severity=rule.severity,
                file=file,
                line=line,
                statement=compact[:240],
                why=rule.why,
                rewrite=rule.rewrite,
                table=table,
            )
        )
    return findings


def suggest_rewrite(stmt: str) -> List[Tuple[Rule, str]]:
    """Return (rule, rewrite hint) for each matching rule on a statement/file chunk."""
    out: List[Tuple[Rule, str]] = []
    for rule in RULES:
        if rule.pattern.search(stmt):
            out.append((rule, rule.rewrite))
    return out


def bump_severity(current: str, target: str) -> str:
    if SEVERITY_RANK.get(target, 0) > SEVERITY_RANK.get(current, 0):
        return target
    return current
