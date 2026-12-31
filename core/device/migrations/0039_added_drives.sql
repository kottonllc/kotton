-- Which drives a host keeps this device has added: the person's answer, on this device, to how it
-- holds the drive (kotton-protocol's *A drive is where things live and a device keeps what its
-- person chose*). One row per person and drive, by the drive's id, and no row for a drive this
-- device has not answered for. It is this device's own and is sent nowhere.
-- `kotton_device::users::added` writes and reads it.
CREATE TABLE IF NOT EXISTS added_drives (
    user_id  TEXT    NOT NULL,
    drive_id TEXT    NOT NULL,
    added_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, drive_id)
);

-- A device that kept a drive before this goes on keeping it as it did. The one drive a device
-- keeps a tree of is the person's first (`kotton_wire::ipc::FIRST_DRIVE_ID`).
INSERT OR IGNORE INTO added_drives (user_id, drive_id, added_at)
SELECT DISTINCT user_id, drive_id, CAST(strftime('%s', 'now') AS INTEGER) FROM drives WHERE drive_id = 'first';
