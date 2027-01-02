-- kotton #1333: a drive that the host it was on no longer keeps, until another host lists it.
--
-- One row per person, drive and host, by the drive's id and the host's key: that host kept the drive
-- here and lists it no longer, and no other host is known here to keep it. `called` is what its
-- person calls the drive, which was read from that host. Written as the drive's record at that host
-- is removed, and deleted once any host lists the drive. What this device holds of the drive, and
-- whether it was sent, is as it was. It is this device's own and is sent nowhere.
-- `kotton_peer::daemon::drives` writes and reads it.
CREATE TABLE IF NOT EXISTS drive_let_go (
    user_id  TEXT NOT NULL,
    drive_id TEXT NOT NULL,
    host     BLOB NOT NULL,
    called   TEXT,
    PRIMARY KEY (user_id, drive_id, host)
);
