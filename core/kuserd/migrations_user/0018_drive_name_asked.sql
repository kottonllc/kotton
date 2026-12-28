-- That this person was asked, on this device, what to call a drive of its own: one row, or none before
-- they are. They are asked once, whether or not they gave a name.
CREATE TABLE IF NOT EXISTS drive_name_asked (
    once INTEGER PRIMARY KEY CHECK (once = 1)
);
