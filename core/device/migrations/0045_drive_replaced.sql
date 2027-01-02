-- kotton #1329: a drive whose host its person said is gone, until another host keeps it.
--
-- One row per person and drive, by the drive's id: the key of the host that is gone, the key of the
-- host the drive is to be made at, and what its person calls the drive, which was read from the
-- host that is gone. Written before that host is let go of here, and deleted once the other host
-- keeps the drive and holds what this device held of it. Until then no host keeps the drive, and
-- this row is how the change is finished. It is this device's own and is sent nowhere.
-- `kotton_peer::daemon::drives` writes and reads it.
CREATE TABLE IF NOT EXISTS drive_replaced (
    user_id  TEXT NOT NULL,
    drive_id TEXT NOT NULL,
    gone     BLOB NOT NULL,
    to_host  BLOB NOT NULL,
    called   TEXT,
    PRIMARY KEY (user_id, drive_id)
);
