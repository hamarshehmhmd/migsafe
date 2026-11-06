Subreddit: r/PostgreSQL

Title: migsafe – CLI that flags lock-heavy migration SQL before it hits prod

Body:
We kept shipping “harmless” migrations that weren’t — CREATE INDEX without CONCURRENTLY, ADD COLUMN DEFAULT now(), SET NOT NULL, FK without NOT VALID. On big tables that’s an outage.

I built a small Python CLI + GH Action that scans migration SQL (Prisma, Alembic, goose, flyway, dbmate, plain **/migrations/**/*.sql), scores risk, suggests safer rewrites, and can optionally peek at pg_class to bump severity when the table is large.

`pip install git+https://github.com/hamarshehmhmd/migsafe.git`
`migsafe check .`

AGPL-3.0, I'm the author. Happy to take rule suggestions.
