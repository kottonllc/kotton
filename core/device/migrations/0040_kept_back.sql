-- What this device's last pass with a drive kept back: the packs it would have let go of and kept,
-- because the host has not shown it holds them. One row per person and drive, by the drive's id,
-- while a pass keeps any back; the pass that keeps none back deletes it. `not_at_host` counts the
-- packs not sent to the host or not listed by it, `not_shown` those it lists and could not show.
-- It is this device's own and is sent nowhere. `kotton_device::users::pins` writes and reads it.
CREATE TABLE IF NOT EXISTS kept_back (
    user_id     TEXT    NOT NULL,
    drive_id    TEXT    NOT NULL,
    not_at_host INTEGER NOT NULL,
    not_shown   INTEGER NOT NULL,
    PRIMARY KEY (user_id, drive_id)
);
