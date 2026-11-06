-- Bad: volatile DEFAULT rewrites / locks
ALTER TABLE users ADD COLUMN last_seen timestamptz DEFAULT now();
