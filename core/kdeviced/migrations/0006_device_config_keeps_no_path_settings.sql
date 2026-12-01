-- kdeviced schema v6: device_config keeps no setting for a path the dial does not make.
--
-- The dial makes no hole punch and no TURN allocation: a relay keeps no address for a label
-- and answers none, and a direct path across networks is not built by an address so
-- exchanged. Nothing reads or writes `turn_url`, `turn_username`, `turn_password` or
-- `stun_urls` after this, so the rows go rather than lie unread, `turn_password` with them.
DELETE FROM device_config
 WHERE key IN ('turn_url', 'turn_username', 'turn_password', 'stun_urls');
