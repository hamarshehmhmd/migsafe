Title: Show HN: Migsafe – catch lock-heavy Postgres migrations before they outage

URL: https://github.com/hamarshehmhmd/migsafe

Text:
Schema changes that look fine in a PR (ADD COLUMN … DEFAULT now(), CREATE INDEX without CONCURRENTLY, ALTER TYPE, SET NOT NULL, FK without NOT VALID) take strong locks on Postgres and can stall writes on anything non-trivial. Safe vs unsafe is still tribal knowledge.

migsafe is a small CLI + GitHub Action that:

- scans Prisma / Alembic / goose / flyway / dbmate / **/migrations/**/*.sql
- flags ~14 known-dangerous patterns with rewrite hints
- optional --dsn to raise severity when the table is large
- exits non-zero for CI

Try: `pip install git+https://github.com/hamarshehmhmd/migsafe.git && migsafe check .`

AGPL-3.0. I'm the author — feedback welcome, especially if you've been burned by a migration lock.
