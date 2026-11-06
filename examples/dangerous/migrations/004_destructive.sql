ALTER TABLE sessions DROP COLUMN legacy_token;
ALTER TABLE sessions RENAME COLUMN sid TO session_id;
TRUNCATE TABLE audit_scratch;
DELETE FROM tmp_import;
VACUUM FULL users;
REINDEX TABLE users;
ALTER TABLE users ADD COLUMN active boolean NOT NULL;
ALTER TABLE users ADD PRIMARY KEY (id);
DROP INDEX users_old_idx;
