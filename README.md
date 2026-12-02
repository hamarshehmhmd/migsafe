# migsafe

[![CI](https://github.com/hamarshehmhmd/migsafe/actions/workflows/ci.yml/badge.svg)](https://github.com/hamarshehmhmd/migsafe/actions/workflows/ci.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)

**Scan Postgres migration SQL for lock-heavy / outage-prone patterns before they hit production.**

![migsafe demo](docs/demo.gif)

Full narrated demo (~2–3 min): [demo.mp4](https://github.com/hamarshehmhmd/migsafe/releases/download/v0.1.0/demo.mp4)

## Why

Schema changes that look harmless in a PR — `ADD COLUMN … DEFAULT now()`, `CREATE INDEX` without `CONCURRENTLY`, `ALTER … TYPE`, `SET NOT NULL`, FK/CHECK without `NOT VALID` — take strong locks on Postgres and can stall writes (or rewrite the table) on anything non-trivial.

`strong_migrations` and `squawk` help in their ecosystems, but teams still ship these patterns in raw SQL, Prisma `migration.sql`, goose/flyway/dbmate, Alembic `.sql`, and Django SQL. Knowing which change is safe is still tribal knowledge.

`migsafe` is a focused Python CLI + GitHub Action that:

- finds migration SQL in common layouts
- matches ~14 known-dangerous Postgres patterns
- scores severity and prints a safer rewrite hint
- optionally connects to a live DB to raise severity when the table is large
- exits non-zero for CI

Stdlib only. Optional `psycopg` for `--dsn`.

## Install

```sh
pip install git+https://github.com/hamarshehmhmd/migsafe.git
```

Or one-liner installer (`uv tool` → `pipx` → private venv):

```sh
curl -fsSL https://raw.githubusercontent.com/hamarshehmhmd/migsafe/main/install.sh | sh
```

Python 3.9+. Live enrichment: `pip install 'migsafe[live]'` (pulls `psycopg`).

## Usage

```sh
migsafe check [PATH…]          # scan migrations; exit 1 on high/critical
migsafe rules                  # list detection rules
migsafe rewrite FILE           # print safer-SQL hints for a file
migsafe check --dsn postgresql://…   # enrich with pg_class sizes / reltuples
```

Try the bundled samples:

```sh
git clone https://github.com/hamarshehmhmd/migsafe && cd migsafe
migsafe check examples/dangerous
# → CRITICAL MS001 ADD COLUMN … DEFAULT now()
# → HIGH     MS003 CREATE INDEX without CONCURRENTLY
# → …
# exit 1

migsafe check examples/safe
# → No risky migration patterns found.
# exit 0
```

### CI

```sh
migsafe check . --format annotations --fail-on high,critical
```

`--format json` is available for custom dashboards.

### GitHub Action

The composite action in [`action.yml`](action.yml) sets up Python 3.13, installs this repository, and runs:

```sh
migsafe check <path…> --fail-on <fail-on> --format annotations --color never [--dsn <dsn>]
```

`path` is split on whitespace into separate arguments. A leading `~` is expanded; every other token is literal (globs are not expanded). `fail-on` is a single argument. `dsn`, when set, is a single `--dsn` argument and selects the optional `psycopg` install. The action does not define outputs. Findings are GitHub annotations, and the step exits `1` when a finding's severity is listed in `fail-on`.

| Input | Required | Default | What it accepts |
| --- | --- | --- | --- |
| `path` | no | `.` | Space-separated filesystem paths. Tokens that start with `-` or contain shell metacharacters are rejected. |
| `fail-on` | no | `high,critical` | Comma-separated `info`, `low`, `medium`, `high`, `critical`. Blank means the default. |
| `dsn` | no | empty | Postgres DSN, passed through unchanged except that control characters are rejected. |

The published release tag is [`v0.1.0`](https://github.com/hamarshehmhmd/migsafe/releases/tag/v0.1.0). That copy of `action.yml` pastes `path` and `fail-on` into the shell script. This repository's package version **0.1.1** is the planned composite-action release. **`v0.1.1` is not tagged yet.** After the tag exists, checkout the repo and call the action:

```yaml
name: migsafe
on:
  pull_request:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hamarshehmhmd/migsafe@v0.1.1
        with:
          path: .
          fail-on: high,critical
          # dsn: ${{ secrets.MIGSAFE_DSN }}
```

Until that tag exists, use the CLI workflow in [`examples/github-action/migsafe.yml`](examples/github-action/migsafe.yml). That workflow can pin the existing release:

```yaml
- uses: actions/checkout@v4
- uses: actions/setup-python@v5
  with:
    python-version: "3.13"
- run: pip install git+https://github.com/hamarshehmhmd/migsafe.git@v0.1.1
- run: migsafe check . --format annotations --fail-on high,critical --color never
```

### What it finds

| ID | Pattern | Default severity |
| --- | --- | --- |
| MS001 | `ADD COLUMN` + volatile `DEFAULT` (`now()`, `nextval`, …) | critical |
| MS002 | `ADD COLUMN … NOT NULL` without `DEFAULT` | high |
| MS003 | `CREATE INDEX` without `CONCURRENTLY` | high |
| MS004 | `DROP INDEX` without `CONCURRENTLY` | medium |
| MS005 | `ALTER COLUMN … TYPE` | critical |
| MS006 | `SET NOT NULL` without NOT VALID → VALIDATE pattern | high |
| MS007 | `ADD … FOREIGN KEY` / `CHECK` without `NOT VALID` | high |
| MS008 | `DROP COLUMN` | medium |
| MS009 | `RENAME COLUMN` / `RENAME TABLE` | medium |
| MS010 | `TRUNCATE` / `DELETE` without `WHERE` | critical |
| MS011 | `VACUUM FULL` / `REINDEX` without `CONCURRENTLY` | critical |
| MS012 | expression `CREATE INDEX` without `CONCURRENTLY` | high |
| MS013 | `ADD COLUMN` + constant `DEFAULT` (rewrite on PG &lt; 11) | medium |
| MS014 | `ADD PRIMARY KEY` / `UNIQUE` without `USING INDEX` | high |

With `--dsn`, large tables (default ≥ 100 MiB or ≥ 1M estimated rows) bump severity via `pg_total_relation_size` / `reltuples`.

### Paths scanned

`**/migrations/**/*.sql`, Prisma `migration.sql`, Alembic `.sql`, goose / flyway / dbmate / liquibase folders, `db/migrate`, supabase migrations, plus any `.sql` file you pass directly.

## License

GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`). See [LICENSE](LICENSE).

Commercial licenses **without** AGPL obligations are available from the author — open an issue or email via the GitHub profile.

## Author

Mohammad Hamarsheh ([@hamarshehmhmd](https://github.com/hamarshehmhmd))
