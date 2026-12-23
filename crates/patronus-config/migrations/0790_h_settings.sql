-- Operator settings kept in system_config (web.*, update.*, auth.*, ui.default): who changed a value, when, what it was.
-- One row per change; `old_value` NULL = the key was not set (the default applied), so a revert deletes the key.
-- Part of the export (small, pruned to the newest 100 rows per key), so backups and restores carry it.
CREATE TABLE IF NOT EXISTS setting_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT,
    changed_by TEXT NOT NULL DEFAULT 'system',
    changed_at INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'api'
);
CREATE INDEX IF NOT EXISTS idx_setting_history_key ON setting_history(key, id DESC);
