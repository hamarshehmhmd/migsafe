"""Optional live Postgres enrichment: upgrade severity for large tables."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .rules import RULES, Finding, bump_severity, get_rule

# Tables larger than this (bytes) or with more estimated rows bump severity.
DEFAULT_BYTES = 100 * 1024 * 1024  # 100 MiB
DEFAULT_ROWS = 1_000_000


@dataclass
class TableStats:
    name: str  # possibly schema-qualified, lowercased unquoted
    bytes: int
    est_rows: int


def _normalize(name: str) -> str:
    name = name.strip().strip('"')
    if "." in name:
        schema, table = name.split(".", 1)
        return f"{schema.strip().strip(chr(34)).lower()}.{table.strip().strip(chr(34)).lower()}"
    return name.lower()


def fetch_table_stats(dsn: str) -> Dict[str, TableStats]:
    """Query pg_class for relation size + reltuples. Requires psycopg."""
    try:
        import psycopg
    except ImportError as e:  # pragma: no cover
        raise SystemExit(
            "live --dsn requires psycopg. Install with: pip install 'migsafe[live]' "
            "or pip install 'psycopg[binary]'"
        ) from e

    sql = """
    SELECT
      n.nspname || '.' || c.relname AS qual,
      c.relname AS name,
      COALESCE(pg_total_relation_size(c.oid), 0) AS bytes,
      COALESCE(c.reltuples, 0)::bigint AS est_rows
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p', 'm')
      AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    """
    out: Dict[str, TableStats] = {}
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            for qual, name, nbytes, est_rows in cur.fetchall():
                stats = TableStats(name=qual, bytes=int(nbytes), est_rows=int(est_rows))
                out[_normalize(qual)] = stats
                out[_normalize(name)] = stats  # bare name → last wins; good enough
    return out


def enrich(
    findings: List[Finding],
    stats: Dict[str, TableStats],
    large_bytes: int = DEFAULT_BYTES,
    large_rows: int = DEFAULT_ROWS,
) -> List[Finding]:
    """Attach size info and bump severity when the table is large."""
    for f in findings:
        if not f.table:
            continue
        key = _normalize(f.table)
        st = stats.get(key)
        if not st:
            # try bare table if qualified
            if "." in key:
                st = stats.get(key.split(".", 1)[1])
        if not st:
            continue
        f.table_bytes = st.bytes
        f.table_est_rows = st.est_rows
        is_large = st.bytes >= large_bytes or st.est_rows >= large_rows
        if not is_large:
            continue
        rule = get_rule(f.rule_id)
        bump = rule.large_bump if rule else None
        if bump:
            f.severity = bump_severity(f.severity, bump)
            f.why = (
                f.why
                + f" [live: {f.table} ≈ {st.est_rows:,} rows / {st.bytes:,} bytes — severity raised]"
            )
    return findings
