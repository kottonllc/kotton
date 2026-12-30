-- The key of each node of the person's that `device revoke` removed on this
-- device (kottonllc/kotton#1243). The person's membership set syncs, and an
-- entry has more than one writer, so an entry under a key removed here can come
-- in later: the projection of the set removes it from the set and makes no row
-- for it (`kotton_peer::daemon::nodes::project_membership_into_allowlist`).
-- A row goes when the person pairs the key on this device again, which is their
-- later word (`kotton_peer::daemon::db::insert_paired_node`).
--
-- It is this device's own, and no vault, relay or other device is shown it.
-- `user_id` makes it one of the device tables a vault leaves empty and sweeps
-- by `user_id` (`kvaultd::tenancy`), and a person's removal sweeps here.
CREATE TABLE IF NOT EXISTS removed_devices (
    user_id     TEXT NOT NULL,
    public_key  BLOB NOT NULL,
    PRIMARY KEY (user_id, public_key)
);
