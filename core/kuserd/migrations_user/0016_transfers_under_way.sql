-- The apps with a copy to or from the computer under way for this person, and which way it goes:
-- 'bringing-in' or 'saving-out'. A row is written when copying begins and removed when the copy is
-- over by itself, so one found at an app's start is of a copy that was cut short. It holds no name,
-- no folder, no count and nothing of where on the computer the copy was going.
CREATE TABLE IF NOT EXISTS transfers_under_way (
    app_id TEXT NOT NULL PRIMARY KEY,
    direction TEXT NOT NULL
);
