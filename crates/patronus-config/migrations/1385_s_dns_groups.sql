-- Per-group DNS filtering (docs/DNS-FILTERING.md "Per-group filtering").
-- A DNS policy now chooses WHICH catalog lists apply to its devices:
--   lists_mode  global = the catalog selection (enabled lists), none = no filtering at all
--               (not even the global lists), custom = exactly the lists named in
--               seg_dns_policy_lists (a list need not be enabled globally).
--   use_allow   the global allow list applies to this policy.
-- Built-in policies: none, standard (default for every device), strict.
-- The default policy for devices without one is lan_settings `dns.default_policy` (a policy name).
ALTER TABLE seg_dns_policies ADD COLUMN lists_mode TEXT NOT NULL DEFAULT 'global';
ALTER TABLE seg_dns_policies ADD COLUMN use_allow INTEGER NOT NULL DEFAULT 1;
ALTER TABLE seg_dns_policies ADD COLUMN builtin INTEGER NOT NULL DEFAULT 0;
-- policies that did not inherit the global lists meant "not the global lists": keep that meaning
UPDATE seg_dns_policies SET lists_mode = 'none', use_allow = 0 WHERE inherit_global = 0;

-- lists of a `custom` policy, by list name (dnsf_lists.name: stable across export/import)
CREATE TABLE IF NOT EXISTS seg_dns_policy_lists (
    policy_id INTEGER NOT NULL REFERENCES seg_dns_policies(id) ON DELETE CASCADE,
    list_name TEXT NOT NULL,
    PRIMARY KEY (policy_id, list_name)
);

INSERT OR IGNORE INTO seg_dns_policies
    (name, description, block_mode, blocklist_urls, family, log_queries, log_retention_days,
     inherit_global, updated_at, lists_mode, use_allow, builtin)
VALUES
    ('none', 'No filtering at all: no catalog list, no allow list, no global block list', 'nxdomain', '', 0, 0, 7, 0, 0, 'none', 0, 1),
    ('standard', 'The global selection (Filter lists page): the default for every device', 'nxdomain', '', 0, 0, 7, 1, 0, 'global', 1, 1),
    ('strict', 'Hagezi Pro++ + threat intel + Phishing Army, family lists and safe search', 'nxdomain', '', 1, 0, 7, 0, 0, 'custom', 1, 1);
INSERT OR IGNORE INTO seg_dns_policy_lists (policy_id, list_name)
    SELECT id, 'hagezi-pro-plus' FROM seg_dns_policies WHERE name = 'strict';
INSERT OR IGNORE INTO seg_dns_policy_lists (policy_id, list_name)
    SELECT id, 'hagezi-tif-mini' FROM seg_dns_policies WHERE name = 'strict';
INSERT OR IGNORE INTO seg_dns_policy_lists (policy_id, list_name)
    SELECT id, 'phishing-army' FROM seg_dns_policies WHERE name = 'strict';

-- Measured data (NON_CONFIG_TABLES in store.rs):
-- dnsf_clientmap: which client address is answered with which policy right now (reserved address,
--   DHCP lease, IPv6 address learned from the neighbour table), rewritten by the mapper.
-- dnsf_policy_hits: blocked answers per policy and day.
CREATE TABLE IF NOT EXISTS dnsf_clientmap (
    ip         TEXT PRIMARY KEY,
    device_id  INTEGER NOT NULL,
    name       TEXT NOT NULL DEFAULT '',
    mac        TEXT NOT NULL DEFAULT '',
    policy_id  INTEGER NOT NULL,
    policy     TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT '',
    seen_at    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS dnsf_policy_hits (
    policy  TEXT NOT NULL,
    day     INTEGER NOT NULL,
    blocked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (policy, day)
);
