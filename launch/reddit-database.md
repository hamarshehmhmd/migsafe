Subreddit: r/Database

Title: Open-source linter for outage-prone Postgres DDL in migration files

Body:
Built a focused CLI that catches the Postgres DDL patterns that lock tables in production migrations (volatile DEFAULT, non-concurrent indexes, ALTER TYPE, unscoped DELETE/TRUNCATE, VACUUM FULL, etc.).

Works on Prisma / Alembic / goose / flyway / dbmate paths. Optional --dsn to raise severity from real table sizes.

Repo: https://github.com/hamarshehmhmd/migsafe

I'm the author — AGPL-3.0, commercial licenses available.
