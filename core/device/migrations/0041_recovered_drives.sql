-- Which drives a person's identity was recovered from on this device while the drive was not added
-- here, so that Kotton asks how this device holds it. One row per person and drive, by the drive's
-- id: a recovery writes it, and adding the drive deletes it. It is this device's own and is sent
-- nowhere. `kotton_device::users::added` writes and reads it.
CREATE TABLE IF NOT EXISTS recovered_drives (
    user_id  TEXT NOT NULL,
    drive_id TEXT NOT NULL,
    PRIMARY KEY (user_id, drive_id)
);
