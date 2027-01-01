-- The other computers of the person's that were paired here, and the introductions a host has
-- not yet taken (kottonllc/kotton#1321;
-- `kotton_device::users::drive_devices`, *A host enrolled later*).
--
-- `introduced_devices` holds the key of each computer paired here. A host this computer enrols
-- later is introduced to those the person's synced set still names, and to no key that only the set
-- names. A row goes when the computer is removed on this computer.
--
-- `introductions_owed` is `withdrawals_owed` for the other word: an introduction is owed to a host
-- from before it is asked until it answers that it took it, and every later sync pass tells it
-- again, its time as it was said. Removing the computer on this computer deletes what is owed for
-- it. What is owed for one the set no longer names stays here and is not told again.
--
-- Both are this device's own, and no host, relay or other device is shown them. `user_id` makes
-- each one of the device tables a host leaves empty and sweeps by `user_id` (`kvaultd::tenancy`).
CREATE TABLE IF NOT EXISTS introduced_devices (
    user_id     TEXT NOT NULL,
    public_key  BLOB NOT NULL,
    PRIMARY KEY (user_id, public_key)
);
CREATE TABLE IF NOT EXISTS introductions_owed (
    user_id     TEXT    NOT NULL,
    vault_key   BLOB    NOT NULL,
    public_key  BLOB    NOT NULL,
    device_did  TEXT    NOT NULL,
    said_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (user_id, vault_key, public_key)
);
