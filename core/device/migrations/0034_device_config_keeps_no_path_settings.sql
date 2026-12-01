-- The legacy `device_config` in agent.db keeps no setting for a path the dial does not make.
--
-- Its rows move to system/device.db once, on first contact; a row that lingered here because
-- device.db was already populated is read by nothing. The dial makes no hole punch and no
-- TURN allocation, so `turn_url`, `turn_username`, `turn_password` and `stun_urls` go here as
-- they go from device.db (kdeviced's `0006_device_config_keeps_no_path_settings.sql`), and a
-- first-contact move after this carries none of them.
DELETE FROM device_config
 WHERE key IN ('turn_url', 'turn_username', 'turn_password', 'stun_urls');
