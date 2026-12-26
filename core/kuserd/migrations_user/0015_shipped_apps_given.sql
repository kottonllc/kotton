-- The apps that ship with Kotton which this person has been given grants for: at the app's first
-- opening for them, or by their own approval at the terminal. A first opening gives only where
-- there is no row, so a grant the person took back is not given again by a later one.
CREATE TABLE IF NOT EXISTS shipped_apps_given (
    app_id TEXT NOT NULL PRIMARY KEY
);

-- A grant kept for an app that is not installed is one the person gave to an app that ships.
INSERT OR IGNORE INTO shipped_apps_given (app_id)
    SELECT app_id FROM app_grant_envelopes WHERE app_id NOT IN (SELECT app_id FROM app_registry);
