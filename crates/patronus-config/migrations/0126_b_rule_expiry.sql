-- A firewall rule that removes itself (lane b, "firewall truth"): the time (unix seconds)
-- after which the web service deletes the rule as a recorded change ("Rule 7 expired").
-- Configuration: it is exported, rolled back and restored with the rule it belongs to.
CREATE TABLE IF NOT EXISTS fw_rule_expiry (
    rule_id    INTEGER PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
