-- Certificate manager (lane y, patronus-network/src/certmgr.rs) and ACME
-- (acme.rs): own certificate authorities, issued/imported/ACME certificates,
-- certificate signing requests, what each certificate is used for, ACME
-- accounts and DNS providers. These rows are bookkeeping; the key material
-- lives in 0600 files under /var/lib/patronus/pki (never in this database,
-- never in an export or a revision), so every table is in NON_CONFIG_TABLES.
CREATE TABLE IF NOT EXISTS pki_cas (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,                 -- root | intermediate | imported
    parent_id INTEGER,                  -- issuing CA of an intermediate
    subject TEXT NOT NULL DEFAULT '',
    key_type TEXT NOT NULL DEFAULT '',
    has_key INTEGER NOT NULL DEFAULT 1, -- 0 = a trust anchor we cannot sign with
    serial TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL DEFAULT '',
    not_before INTEGER NOT NULL DEFAULT 0,
    not_after INTEGER NOT NULL DEFAULT 0,
    warn_state TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pki_certs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,               -- issued | imported | acme | csr
    ca_id INTEGER,                      -- issuing own CA, if any
    subject TEXT NOT NULL DEFAULT '',
    sans TEXT NOT NULL DEFAULT '[]',    -- JSON array of "DNS:x" / "IP:y" / "email:z"
    usage TEXT NOT NULL DEFAULT 'server', -- server | client | both
    key_type TEXT NOT NULL DEFAULT '',
    has_key INTEGER NOT NULL DEFAULT 1,
    serial TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL DEFAULT '',
    not_before INTEGER NOT NULL DEFAULT 0,
    not_after INTEGER NOT NULL DEFAULT 0,
    revoked_at INTEGER,
    revoke_reason TEXT,
    warn_state TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pki_csrs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    subject TEXT NOT NULL DEFAULT '',
    sans TEXT NOT NULL DEFAULT '[]',
    key_type TEXT NOT NULL DEFAULT '',
    usage TEXT NOT NULL DEFAULT 'server',
    status TEXT NOT NULL DEFAULT 'pending', -- pending | signed
    cert_id INTEGER,
    created_at INTEGER NOT NULL
);
-- target: web | openvpn | ipsec | revproxy:<frontend>
CREATE TABLE IF NOT EXISTS pki_uses (
    target TEXT PRIMARY KEY,
    cert_id INTEGER,
    ca_id INTEGER,
    applied_at INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
-- ACME (RFC 8555)
CREATE TABLE IF NOT EXISTS acme_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    directory TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    kid TEXT NOT NULL DEFAULT '',        -- account URL
    created_at INTEGER NOT NULL,
    UNIQUE (directory, email)
);
-- DNS-01 providers; the secret (API token, key) is a 0600 file named after `name`
CREATE TABLE IF NOT EXISTS acme_providers (
    name TEXT PRIMARY KEY,
    kind TEXT NOT NULL,                 -- cloudflare | digitalocean | route53 | godaddy | gcloud | rfc2136
    config TEXT NOT NULL DEFAULT '{}',  -- JSON, no secrets (zone, region, server, key name, ...)
    created_at INTEGER NOT NULL
);
-- one row per certificate that is obtained and renewed through ACME
CREATE TABLE IF NOT EXISTS acme_certs (
    cert_id INTEGER PRIMARY KEY,
    account_id INTEGER NOT NULL,
    domains TEXT NOT NULL,              -- JSON array
    challenge TEXT NOT NULL,            -- http-01 | dns-01
    provider TEXT NOT NULL DEFAULT '',
    key_type TEXT NOT NULL DEFAULT 'ec-p256',
    auto_renew INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'pending', -- pending | valid | failed
    last_error TEXT NOT NULL DEFAULT '',
    last_attempt INTEGER NOT NULL DEFAULT 0,
    renew_after INTEGER NOT NULL DEFAULT 0, -- retry / jitter gate
    renewed_at INTEGER NOT NULL DEFAULT 0,
    renewals INTEGER NOT NULL DEFAULT 0
);
