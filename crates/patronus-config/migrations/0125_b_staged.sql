-- Staged changes (lane b, staged apply): what an admin collected in the browser
-- but has not applied yet. One row = one API call (method, path, body) kept on the
-- server per user, so it survives a page reload and shows up on another device.
-- Not configuration (NON_CONFIG_TABLES): a rollback must not drop a person's work list.
CREATE TABLE IF NOT EXISTS staged_changes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT NOT NULL,
    seq             INTEGER NOT NULL,        -- order of replay within the user's set
    method          TEXT NOT NULL,
    path            TEXT NOT NULL,
    query           TEXT NOT NULL DEFAULT '',
    body            TEXT NOT NULL DEFAULT '',
    content_type    TEXT NOT NULL DEFAULT 'application/json',
    label           TEXT NOT NULL DEFAULT '',  -- plain sentence for the list
    base_generation INTEGER,                   -- live generation when it was staged
    created_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS staged_changes_user ON staged_changes (username, seq);
