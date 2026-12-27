-- Lane B: FQDN host-alias entries. The configured names stay in
-- firewall_aliases.entries; what they resolved to (and when) lives here.
-- Measured data (NON_CONFIG): a rollback must not rewind it, a restore
-- re-resolves.
CREATE TABLE IF NOT EXISTS firewall_alias_resolved (
    alias TEXT NOT NULL,
    host TEXT NOT NULL,
    addrs TEXT NOT NULL DEFAULT '[]',   -- JSON array of address strings (last good answer)
    ttl INTEGER,                        -- seconds, smallest TTL of the last good answer
    last_attempt INTEGER,
    last_ok INTEGER,
    status TEXT,
    PRIMARY KEY (alias, host)
);
