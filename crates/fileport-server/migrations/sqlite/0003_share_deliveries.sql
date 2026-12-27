-- The optional deliveries switched on for a share, as a comma-separated
-- list of their kinds (for example 'webdav'). The web pages serve every
-- share and are not listed.
ALTER TABLE shares ADD COLUMN deliveries TEXT NOT NULL DEFAULT '';
