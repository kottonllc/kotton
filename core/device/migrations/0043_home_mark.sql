-- The mark of the router a host was last reached behind, where it was reached at a private address on
-- this device's own link, in hex; none for every other row. It says where this device may ask for
-- the host, and no time is kept with it. It is this device's own and is sent nowhere.
-- `kotton_peer::daemon::db` writes and reads it.
ALTER TABLE paired_nodes ADD COLUMN home_mark TEXT;
