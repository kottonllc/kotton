-- Where this device holds a channel open to a host its person keeps drives on, to be told of a
-- change there: the person's setting for this device alone, `device hold on|off [<storage>]`.
-- One row per person and storage: `storage` is the storage's key, or empty for every storage that
-- has no row of its own, and `held` is 1 or 0. With no row a channel is held.
-- `kuserd::agent::held_channel` writes and reads it.
CREATE TABLE IF NOT EXISTS hold_settings (
    user_id TEXT    NOT NULL,
    storage BLOB    NOT NULL,
    held    INTEGER NOT NULL,
    PRIMARY KEY (user_id, storage)
);
