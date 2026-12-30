-- CRC-32 checksums of files that were put into ZIP archives. A resumed
-- archive needs them for the files it does not send again; kept here, any
-- replica can continue an archive without reading those files once more.
-- Rows that were not confirmed for a while are removed.
CREATE TABLE file_checksums (
    -- Hash (hex) of mount, path, size and modification time: one version of
    -- a file. Paths are not stored.
    id      TEXT PRIMARY KEY,
    crc32   BIGINT NOT NULL,
    seen_at BIGINT NOT NULL
);
CREATE INDEX file_checksums_seen_at ON file_checksums (seen_at);
