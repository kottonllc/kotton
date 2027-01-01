-- Whether something of a drive is not known to be sent to its host, beside what the last pass with
-- it kept back: 1 from an eject taken with something unsent, or with that not known, or from a
-- change made while a pass ran, until a pass with that host sends everything and keeps nothing back. The row stands while any of the three
-- does. It is this device's own and is sent nowhere. `kotton_device::users::pins` writes and reads it.
ALTER TABLE kept_back ADD COLUMN unsent INTEGER NOT NULL DEFAULT 0;
