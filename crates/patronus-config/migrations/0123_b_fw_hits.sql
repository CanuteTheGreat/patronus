-- Hit counters per firewall / NAT rule (and the default policy): cumulative
-- totals kept across re-applies (nft counters restart at 0 with every apply),
-- and the time a counter last moved. Measured data, not configuration
-- (NON_CONFIG_TABLES): a rollback must not rewind it.
CREATE TABLE IF NOT EXISTS fw_hits (
    tag         TEXT PRIMARY KEY,        -- 12, n3, n3f, default:input
    packets     INTEGER NOT NULL DEFAULT 0,
    bytes       INTEGER NOT NULL DEFAULT 0,
    raw_packets INTEGER NOT NULL DEFAULT 0,   -- last value read from nft
    raw_bytes   INTEGER NOT NULL DEFAULT 0,
    last_hit    INTEGER,                 -- unix seconds, NULL = never
    since       INTEGER NOT NULL         -- when this tag was first seen
);
