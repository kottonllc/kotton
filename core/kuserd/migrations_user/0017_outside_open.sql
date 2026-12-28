-- That an app has a file of this person's open in another program of the computer's, one row an open.
-- A row is written before the program is asked for, and removed where none was started and when the open
-- ends by itself: the person is done, or a grant of the app was taken back. So one found at an app's start
-- is of an open that a lock, a quit or a stop of the daemon ended. It holds no name, no folder, no content, no time and nothing of
-- where on the computer the copy was.
CREATE TABLE IF NOT EXISTS outside_open (
    id INTEGER PRIMARY KEY,
    app_id TEXT NOT NULL
);
