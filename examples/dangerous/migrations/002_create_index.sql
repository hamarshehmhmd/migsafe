-- Bad: CREATE INDEX without CONCURRENTLY
CREATE INDEX users_email_idx ON users (email);
CREATE INDEX users_lower_email_idx ON users (lower(email));
