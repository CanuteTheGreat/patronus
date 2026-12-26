-- Lane G (HA configuration sync v2, redesign 2.2.G): this node's sync bookkeeping and the last self-test
-- report. Measured state, not configuration: listed in NON_CONFIG_TABLES (never exported, never in a
-- revision, never rewound by a rollback), so updating it every 60 s makes no drift.
-- keys: generation (source), source_hash, applied_generation, applied_hash, applied_at, applied_schema,
--       selftest (JSON report of this node), peer_selftest (JSON, what the source last read from its peer),
--       paused (JSON: why the source stopped pushing)
CREATE TABLE IF NOT EXISTS ha_sync_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0
);
