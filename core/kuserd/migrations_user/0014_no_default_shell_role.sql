-- The daemon wrote this role itself, for every person. The desk is the program beside the
-- daemon, which no role names, so the row names nothing. A role a person gave to an app of
-- theirs is not this row, and stays.
DELETE FROM app_roles WHERE role = 'shell' AND app_id = 'sh.kotton.shell';
