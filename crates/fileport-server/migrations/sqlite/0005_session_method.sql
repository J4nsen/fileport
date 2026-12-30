-- How a session was started: 'oidc', or 'local' for a user from the
-- configuration who logged in with a password.
ALTER TABLE admin_sessions ADD COLUMN method TEXT NOT NULL DEFAULT 'oidc';
-- For a password login, a fingerprint of the user's password hash at that
-- time. A session whose fingerprint no longer matches the configuration
-- ends, which is how changing a password logs its user out.
ALTER TABLE admin_sessions ADD COLUMN credential TEXT NOT NULL DEFAULT '';
