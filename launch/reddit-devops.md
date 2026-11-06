Subreddit: r/devops

Title: Tiny CI check for dangerous Postgres migrations

Body:
If your deploy pipeline runs raw SQL migrations and you’ve ever locked a busy table with CREATE INDEX or ALTER TYPE, this might help.

migsafe scans migration files for known-dangerous Postgres patterns, prints rewrite hints, fails CI on high/critical, optional live table-size enrichment.

https://github.com/hamarshehmhmd/migsafe

One-liner: `pip install git+https://github.com/hamarshehmhmd/migsafe.git && migsafe check .`

I'm the author. AGPL-3.0.
