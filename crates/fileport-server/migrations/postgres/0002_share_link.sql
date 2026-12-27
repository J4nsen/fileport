-- The share token, encrypted with a key derived from the server's secret
-- key, so that the admin interface can show a share's link again. NULL for
-- shares created before this column existed.
ALTER TABLE shares ADD COLUMN token_sealed TEXT;
