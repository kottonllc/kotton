-- A withdrawal a drive has not yet taken (kottonllc/kotton#977). `device revoke`
-- tells each of the person's drives to admit a device no longer; a drive that
-- does not answer, or does not take it, is owed the withdrawal, and every later
-- sync pass tells it again until it answers that it took it
-- (`kotton_device::users::drive_devices`, *Owed withdrawals*). A row goes when
-- its drive takes the withdrawal, or when the device is introduced to the
-- person's drives again, which the person's later word puts in its place.
--
-- `vault_key` is the drive's vault, as the drive record names it; a withdrawal
-- is told to the person's pool at that vault, once for every drive kept there.
-- `public_key` and `device_did` are the withdrawn device's, as the withdrawal
-- names them (`TenantDeviceChange`), and `said_at_ms` the time it was said: the
-- one withdrawal is told again, signed afresh under the identity's current key,
-- never a new one with a new time.
--
-- The row is the person's own, on their own device: what they revoked, and
-- which of their drives has not yet heard. No vault, relay or other device is
-- shown it. `user_id` makes it one of the device tables a vault leaves empty
-- and sweeps by `user_id` (`kvaultd::tenancy`).
CREATE TABLE IF NOT EXISTS withdrawals_owed (
    user_id     TEXT    NOT NULL,
    vault_key   BLOB    NOT NULL,
    public_key  BLOB    NOT NULL,
    device_did  TEXT    NOT NULL,
    said_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (user_id, vault_key, public_key)
);
