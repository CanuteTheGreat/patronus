-- Cron jobs (patronus-network/src/cron.rs): scheduled commands the web UI, API and
-- CLI manage. The applier renders the enabled rows into ONE managed file,
-- /etc/cron.d/patronus-jobs, and removes it when no job is enabled.
CREATE TABLE IF NOT EXISTS cron_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    minute TEXT NOT NULL,
    hour TEXT NOT NULL,
    dom TEXT NOT NULL,
    month TEXT NOT NULL,
    dow TEXT NOT NULL,
    user TEXT NOT NULL DEFAULT 'nobody',
    command TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    description TEXT,
    updated_at INTEGER NOT NULL
);
