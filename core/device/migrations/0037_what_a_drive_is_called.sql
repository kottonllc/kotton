-- What a person calls a drive whose name here is another word: the name typed for a first drive on
-- Kotton's card, which stays `personal` to what is keyed by a drive's name (this device's settings
-- of what it keeps among them). It is opened, as `name` is, from what the host keeps sealed, and is
-- NULL for a drive with one name. `kotton_peer::daemon::drives` says who writes it.
ALTER TABLE drives ADD COLUMN called TEXT;
