//! HA configuration sync v2 (redesign 2.2.G): the WHOLE configuration, not a list of sections.
//!
//! * The standby always holds the complete configuration of the owner. Everything is synced except what
//!   belongs to one machine: its interfaces and their addresses (device names differ), the accounts and
//!   API keys, its host name, SSH and web listener settings, its own update bookkeeping and the `ha.*`
//!   keys (see [`LOCAL_TABLES`] / [`is_local_key`]). The rule is a deny list on purpose: a table or key
//!   added later travels by itself, so the standby cannot silently miss a new feature.
//! * Interface names travel as roles (`@lan`, `@wan`): the receiver's appliers resolve them on its own devices.
//! * A document has a schema version. A build writes [`SCHEMA`] and reads [`SCHEMA_OLDEST`]..=[`SCHEMA`]
//!   (version N works with N+1 during a rolling update: the updated standby reads the old owner's documents;
//!   an old standby refuses the new owner's documents with a clean, machine-readable reason, and the sender
//!   pauses instead of failing and retrying).
//! * The hash of a document ignores the order of rows; the generation is kept by the sender
//!   (`ha_sync::next_generation`).
//!
//! Pure functions on JSON values plus one store read ([`export_whole`]); the transport is in the web crate.

use crate::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The schema this build writes.
pub const SCHEMA: i64 = 2;
/// The oldest schema this build still reads.
pub const SCHEMA_OLDEST: i64 = 1;

/// Tables that describe THIS machine's hardware, accounts or listeners; never sent, never replaced.
pub const LOCAL_TABLES: &[&str] = &[
    // devices and their addresses (names and bus positions differ between two machines)
    "interfaces",
    "interface_addresses",
    "vlans",
    "l2_bonds",
    "l2_bond_members",
    "l2_bridges",
    "l2_bridge_members",
    "pppoe_links",
    "wifi_clients",
    // accounts and keys that open THIS machine
    "web_users",
    "api_keys",
    "plugin_keys",
    // the pair's own definition (each node's priority/VIPs are set per member)
    "ha_vips",
];

/// `system_config` / `lan_settings` keys that belong to this machine.
const LOCAL_PREFIXES: &[&str] = &["ha.", "ssh.", "web.", "setup.", "nic.", "node."];
const LOCAL_KEYS: &[&str] = &[
    "general.hostname",
    "general.timezone",
    "update.status",
    "update.offset_min",
    "update.ha_mark",
    "update.ha_peer_key",
    "update.failed_version",
    "update.chosen",
    "defaults.seeded",
];

/// Bookkeeping a background task writes about ITS OWN last run (the GeoIP / ASN database refresh keeps
/// `<area>.db_updated`, `.db_status`, `.db_attempt`): each node refreshes by itself, and a synced copy would
/// change the hash every few minutes and overwrite the standby's own record.
const LOCAL_SUFFIXES: &[&str] = &[
    ".db_updated",
    ".db_status",
    ".db_attempt",
    ".last_update",
    ".last_run",
    ".last_success",
];

pub fn is_local_key(key: &str) -> bool {
    LOCAL_KEYS.contains(&key)
        || LOCAL_PREFIXES.iter().any(|p| key.starts_with(p))
        || LOCAL_SUFFIXES.iter().any(|s| key.ends_with(s))
}

/// Tables whose rows are `key`/`value` settings filtered row by row.
const KEYED_TABLES: &[&str] = &["lan_settings", "system_config"];

/// Columns that name an interface (a device or a role). Longer than v1's list: every table now travels.
const INTERFACE_COLUMNS: &[&str] = &[
    "interface",
    "interface_in",
    "interface_out",
    "member",
    "iface",
    "iface_in",
    "iface_out",
    "ifname",
    "interface_name",
    "parent_interface",
];

fn role_map(interfaces: &Value) -> Vec<(String, String)> {
    interfaces
        .pointer("/tables/interfaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let name = r.get("name")?.as_str()?;
            let role = r.get("role")?.as_str()?;
            (!role.is_empty()).then(|| {
                (
                    name.to_string(),
                    format!("@{}", role.trim_start_matches('@')),
                )
            })
        })
        .collect()
}

fn to_roles(row: &mut Value, roles: &[(String, String)]) {
    let Some(o) = row.as_object_mut() else { return };
    for c in INTERFACE_COLUMNS {
        let Some(Value::String(v)) = o.get(*c) else {
            continue;
        };
        let mapped = v
            .split(',')
            .map(|t| {
                let t = t.trim();
                roles
                    .iter()
                    .find(|(d, _)| d == t)
                    .map(|(_, r)| r.clone())
                    .unwrap_or_else(|| t.to_string())
            })
            .collect::<Vec<_>>()
            .join(",");
        if &mapped != v {
            o.insert((*c).to_string(), Value::String(mapped));
        }
    }
}

fn keep_row(table: &str, row: &Value) -> bool {
    if !KEYED_TABLES.contains(&table) {
        return true;
    }
    row.get("key")
        .and_then(Value::as_str)
        .is_none_or(|k| !is_local_key(k))
}

/// The configuration of `store` as a v2 document:
/// `{"version":2,"schema":2,"whole":true,"tables":{..}}`, local tables and keys removed, interfaces as roles.
pub async fn export_whole(store: &ConfigStore) -> Result<Value> {
    let doc = store.export_json().await?;
    Ok(whole_from_export(&doc))
}

/// [`export_whole`] from an already exported document (tests, and the receiver's own comparison).
pub fn whole_from_export(doc: &Value) -> Value {
    let roles = role_map(doc);
    let mut tables = Map::new();
    if let Some(t) = doc.get("tables").and_then(Value::as_object) {
        for (name, rows) in t {
            if LOCAL_TABLES.contains(&name.as_str()) {
                continue;
            }
            let out: Vec<Value> = rows
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| keep_row(name, r))
                .map(|r| {
                    let mut r = r.clone();
                    to_roles(&mut r, &roles);
                    r
                })
                .collect();
            tables.insert(name.clone(), Value::Array(out));
        }
    }
    json!({"version": 2, "schema": SCHEMA, "whole": true, "tables": tables})
}

/// Why a document was not taken. Serialised as the HTTP error body so the sender can tell "pause" from "failed".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaRefusal {
    /// `schema_too_new` | `schema_too_old` | `not_whole`
    pub code: &'static str,
    pub message: String,
    pub theirs: i64,
}

impl SchemaRefusal {
    pub fn body(&self) -> Value {
        json!({
            "error": self.message,
            "code": self.code,
            "schema": self.theirs,
            "supported": {"oldest": SCHEMA_OLDEST, "newest": SCHEMA},
        })
    }
}

/// The schema window. `Ok(schema)` when this build can read the document.
pub fn check_schema(doc: &Value) -> std::result::Result<i64, SchemaRefusal> {
    let theirs = doc
        .get("schema")
        .and_then(Value::as_i64)
        .or_else(|| doc.get("version").and_then(Value::as_i64))
        .unwrap_or(0);
    if theirs > SCHEMA {
        return Err(SchemaRefusal {
            code: "schema_too_new",
            message: format!(
                "the sender writes configuration schema {theirs}, this node reads {SCHEMA_OLDEST} to {SCHEMA}: \
                 update this node first (nothing was changed here)"
            ),
            theirs,
        });
    }
    if theirs < SCHEMA_OLDEST {
        return Err(SchemaRefusal {
            code: "schema_too_old",
            message: format!(
                "the sender writes configuration schema {theirs}, this node reads {SCHEMA_OLDEST} to {SCHEMA}: \
                 update the sender (nothing was changed here)"
            ),
            theirs,
        });
    }
    Ok(theirs)
}

fn sorted_rows(rows: &[Value]) -> Vec<String> {
    let mut v: Vec<String> = rows.iter().map(crate::hasync::canonical).collect();
    v.sort();
    v
}

/// Hash of a v2 document; row order and key order do not matter.
pub fn whole_hash(doc: &Value) -> String {
    let mut h = Sha256::new();
    let mut names: Vec<&String> = doc
        .get("tables")
        .and_then(Value::as_object)
        .map(|t| t.keys().collect())
        .unwrap_or_default();
    names.sort();
    for n in names {
        let rows = doc["tables"][n].as_array().cloned().unwrap_or_default();
        // an empty table and an absent one are the same thing
        if rows.is_empty() {
            continue;
        }
        h.update(n.as_bytes());
        h.update([0]);
        for r in sorted_rows(&rows) {
            h.update(r.as_bytes());
            h.update([1]);
        }
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash of each non-empty table of a v2 document (what a target keeps so a red self-test can name the tables that changed).
pub fn table_hashes(doc: &Value) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    if let Some(t) = doc.get("tables").and_then(Value::as_object) {
        for (n, rows) in t {
            let rows = rows.as_array().cloned().unwrap_or_default();
            if rows.is_empty() {
                continue;
            }
            let mut h = Sha256::new();
            for r in sorted_rows(&rows) {
                h.update(r.as_bytes());
                h.update([1]);
            }
            out.insert(
                n.clone(),
                h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
            );
        }
    }
    out
}

/// Names of the tables whose rows differ between two v2 documents (for "differs in: ...").
pub fn differing_tables(a: &Value, b: &Value) -> Vec<String> {
    let names = |d: &Value| -> Vec<String> {
        d.get("tables")
            .and_then(Value::as_object)
            .map(|t| t.keys().cloned().collect())
            .unwrap_or_default()
    };
    let mut all = names(a);
    all.extend(names(b));
    all.sort();
    all.dedup();
    let rows = |d: &Value, n: &str| {
        sorted_rows(
            &d.get("tables")
                .and_then(|t| t.get(n))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        )
    };
    all.into_iter()
        .filter(|n| rows(a, n) != rows(b, n))
        .collect()
}

/// The target's own export with every non-local table replaced by the incoming one. `local` is
/// `ConfigStore::export_json` of the target. Keyed tables keep the target's local keys. A table the
/// incoming document has and this build does not know is skipped (a feature this build lacks); a
/// local table in the incoming document is an error (a sender must never send it).
pub fn merge_whole(local: &Value, incoming: &Value) -> Result<Value> {
    check_schema(incoming).map_err(|r| Error::Config(r.message))?;
    if incoming.get("whole").and_then(Value::as_bool) != Some(true) {
        return Err(Error::Config(
            "Invalid sync document: not a whole-configuration document".into(),
        ));
    }
    let in_tables = incoming
        .get("tables")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::Config("Invalid sync document: no 'tables'".into()))?;
    for t in in_tables.keys() {
        if LOCAL_TABLES.contains(&t.as_str()) {
            return Err(Error::Config(format!(
                "Invalid sync document: table {t:?} belongs to one machine and is never synced"
            )));
        }
    }
    for t in KEYED_TABLES {
        for r in in_tables
            .get(*t)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(k) = r.get("key").and_then(Value::as_str) {
                if is_local_key(k) {
                    return Err(Error::Config(format!(
                        "Invalid sync document: setting {k:?} belongs to one machine and is never synced"
                    )));
                }
            }
        }
    }
    let mut doc = local.clone();
    let tables = doc
        .get_mut("tables")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| Error::Config("Invalid configuration document: no 'tables'".into()))?;
    let names: Vec<String> = tables.keys().cloned().collect();
    for name in names {
        if LOCAL_TABLES.contains(&name.as_str()) {
            continue;
        }
        let incoming_rows = in_tables
            .get(&name)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if KEYED_TABLES.contains(&name.as_str()) {
            let mut rows: Vec<Value> = tables[&name]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|r| !keep_row(&name, r))
                .collect();
            rows.extend(incoming_rows);
            tables.insert(name, Value::Array(rows));
        } else {
            // a table the sender does not have is empty there: the standby must not keep stale rows
            tables.insert(name, Value::Array(incoming_rows));
        }
    }
    Ok(doc)
}

/// Roles (`@wan`, `@opt2`) the incoming document names that no interface of THIS node has. A node that
/// would apply such a document ends up with rules naming a device it does not own, so the receive is
/// refused with the list (the operator assigns the role on this node, then the push goes through).
pub fn missing_roles(local: &Value, incoming: &Value) -> Vec<String> {
    let have: std::collections::BTreeSet<String> =
        role_map(local).into_iter().map(|(_, r)| r).collect();
    let mut miss = std::collections::BTreeSet::new();
    for rows in incoming
        .get("tables")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|t| t.values())
    {
        for r in rows.as_array().into_iter().flatten() {
            // a rule the product itself writes (the anti-lockout rule names @mgmt) exists on every node,
            // whatever its interfaces are: it is not the operator's choice and cannot be assigned away
            if r.get("origin").and_then(Value::as_str) == Some("system") {
                continue;
            }
            for c in INTERFACE_COLUMNS {
                let Some(v) = r.get(*c).and_then(Value::as_str) else {
                    continue;
                };
                for t in v.split(',').map(str::trim) {
                    let Some(role) = t.strip_prefix('@') else {
                        continue;
                    };
                    if role.contains(':') || !crate::store::is_valid_role(role) {
                        continue; // @group:x and other specials are not roles
                    }
                    if !have.contains(t) {
                        miss.insert(t.to_string());
                    }
                }
            }
        }
    }
    miss.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> (tempfile::TempDir, ConfigStore) {
        let d = tempfile::tempdir().unwrap();
        let s = ConfigStore::open(d.path().join("c.db")).await.unwrap();
        (d, s)
    }

    async fn put(s: &ConfigStore, sql: &str) {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(s.pool().unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn the_whole_configuration_travels_but_local_values_stay_local() {
        let (_d, s) = store().await;
        put(
            &s,
            "INSERT INTO interfaces (name, role, updated_at) VALUES ('enp3s0','lan',1), ('enp4s0','wan',1)",
        )
        .await;
        put(
            &s,
            "INSERT INTO lan_settings (key, value, updated_at) VALUES ('dns.mode','forward',1), ('ha.priority','150',1), ('ha.cfgsync.api_key','secret',1), ('guest.enabled','1',1)",
        )
        .await;
        put(
            &s,
            "INSERT INTO system_config (key, value, updated_at) VALUES ('general.hostname','alpha',1), ('ssh.port','2222',1), ('smtp.host','mail',1)",
        )
        .await;
        put(
            &s,
            "INSERT INTO nat_rules (name, nat_type, protocol, interface_in, interface_out, enabled, created_at, updated_at) VALUES ('a','dnat','tcp','enp4s0',NULL,1,1,1)",
        )
        .await;
        let d = export_whole(&s).await.unwrap();
        assert_eq!(d["schema"], SCHEMA);
        for t in LOCAL_TABLES {
            assert!(d["tables"].get(*t).is_none(), "{t} must stay local");
        }
        let keys = |t: &str| -> Vec<String> {
            d["tables"][t]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["key"].as_str().unwrap().to_string())
                .collect()
        };
        let ls = keys("lan_settings");
        assert!(ls.contains(&"dns.mode".into()) && ls.contains(&"guest.enabled".into()));
        assert!(!ls.iter().any(|k| k.starts_with("ha.")), "{ls:?}");
        let sc = keys("system_config");
        assert!(sc.contains(&"smtp.host".into()), "{sc:?}");
        assert!(!sc.contains(&"general.hostname".into()) && !sc.contains(&"ssh.port".into()));
        assert_eq!(d["tables"]["nat_rules"][0]["interface_in"], "@wan");
        // a table nobody listed anywhere is in: the standby is complete by default
        assert!(d["tables"].get("seg_devices").is_some());
    }

    #[test]
    fn schema_window_refuses_a_newer_schema_with_a_reason() {
        assert_eq!(check_schema(&json!({"schema": SCHEMA})), Ok(SCHEMA));
        assert_eq!(check_schema(&json!({"version": 1})), Ok(1), "N-1 is read");
        let e = check_schema(&json!({"schema": SCHEMA + 1})).unwrap_err();
        assert_eq!(e.code, "schema_too_new");
        assert!(
            e.message.contains("update this node first"),
            "{}",
            e.message
        );
        assert_eq!(e.body()["supported"]["newest"], SCHEMA);
        let e = check_schema(&json!({})).unwrap_err();
        assert_eq!(e.code, "schema_too_old");
        // merge refuses it before touching anything
        let local = json!({"version":2,"tables":{"nat_rules":[{"id":1}]}});
        let bad = json!({"schema": SCHEMA + 1, "whole": true, "tables": {}});
        assert!(merge_whole(&local, &bad)
            .unwrap_err()
            .to_string()
            .contains("schema"));
    }

    #[test]
    fn merge_replaces_everything_but_keeps_local_rows_and_keys() {
        let local = json!({"version":2,"tables":{
            "nat_rules":[{"id":9,"name":"stale"}],
            "firewall_rules":[{"id":3,"name":"stale"}],
            "interfaces":[{"name":"enp9s0","role":"lan"}],
            "web_users":[{"name":"admin"}],
            "lan_settings":[
                {"key":"ha.priority","value":"100","updated_at":1},
                {"key":"dns.mode","value":"local","updated_at":1}],
            "system_config":[
                {"key":"general.hostname","value":"bravo","updated_at":1},
                {"key":"smtp.host","value":"old","updated_at":1}]}});
        let incoming = json!({"version":2,"schema":2,"whole":true,"tables":{
            "nat_rules":[{"id":1,"name":"new"}],
            "lan_settings":[{"key":"dns.mode","value":"forward","updated_at":5}],
            "system_config":[{"key":"smtp.host","value":"new","updated_at":5}]}});
        let m = merge_whole(&local, &incoming).unwrap();
        assert_eq!(m["tables"]["nat_rules"], json!([{"id":1,"name":"new"}]));
        assert_eq!(
            m["tables"]["firewall_rules"],
            json!([]),
            "the owner has no rules: the standby has none"
        );
        assert_eq!(m["tables"]["interfaces"], local["tables"]["interfaces"]);
        assert_eq!(m["tables"]["web_users"], local["tables"]["web_users"]);
        let ls: Vec<(&str, &str)> = m["tables"]["lan_settings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["key"].as_str().unwrap(), r["value"].as_str().unwrap()))
            .collect();
        assert!(ls.contains(&("ha.priority", "100")) && ls.contains(&("dns.mode", "forward")));
        assert_eq!(ls.len(), 2);
        let sc: Vec<(&str, &str)> = m["tables"]["system_config"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["key"].as_str().unwrap(), r["value"].as_str().unwrap()))
            .collect();
        assert!(sc.contains(&("general.hostname", "bravo")) && sc.contains(&("smtp.host", "new")));
    }

    #[test]
    fn merge_refuses_a_sender_that_sends_local_things() {
        let local = json!({"version":2,"tables":{"lan_settings":[]}});
        let t = json!({"schema":2,"whole":true,"tables":{"web_users":[]}});
        assert!(merge_whole(&local, &t)
            .unwrap_err()
            .to_string()
            .contains("web_users"));
        let k = json!({"schema":2,"whole":true,"tables":{"lan_settings":[{"key":"ha.standby","value":"off"}]}});
        assert!(merge_whole(&local, &k)
            .unwrap_err()
            .to_string()
            .contains("ha.standby"));
        let v1 = json!({"version":1,"sections":["nat"],"tables":{},"settings":{}});
        assert!(
            merge_whole(&local, &v1).is_err(),
            "a v1 document is not a whole one"
        );
    }

    #[test]
    fn hash_ignores_row_order_and_empty_tables() {
        let a = json!({"tables":{"t":[{"id":1,"x":"a"},{"id":2,"x":"b"}],"e":[]}});
        let b = json!({"tables":{"t":[{"x":"b","id":2},{"id":1,"x":"a"}]}});
        assert_eq!(whole_hash(&a), whole_hash(&b));
        let c = json!({"tables":{"t":[{"id":1,"x":"a"},{"id":2,"x":"c"}]}});
        assert_ne!(whole_hash(&a), whole_hash(&c));
        assert_eq!(differing_tables(&a, &c), vec!["t".to_string()]);
        assert!(differing_tables(&a, &b).is_empty());
    }

    #[test]
    fn local_lists_do_not_overlap_the_v1_sections() {
        for s in crate::hasync::SECTIONS {
            for t in s.tables {
                assert!(
                    !LOCAL_TABLES.contains(t),
                    "{t} is both a v1 section table and local"
                );
            }
            for p in s.prefixes {
                assert!(!is_local_key(&format!("{p}x")), "{p} would be local");
            }
        }
    }

    #[tokio::test]
    async fn a_store_that_received_the_whole_document_exports_the_same_hash() {
        let (_d1, a) = store().await;
        let (_d2, b) = store().await;
        for s in [&a, &b] {
            put(s, "INSERT INTO interfaces (name, role, updated_at) VALUES ('x1','lan',1), ('x2','wan',1)").await;
        }
        // the receiver's devices have other names
        put(
            &b,
            "UPDATE interfaces SET name = CASE role WHEN 'lan' THEN 'eth7' ELSE 'eth8' END",
        )
        .await;
        put(
            &a,
            "INSERT INTO nat_rules (name, nat_type, protocol, interface_in, enabled, created_at, updated_at) VALUES ('n','dnat','tcp','x2',1,1,1)",
        )
        .await;
        put(
            &a,
            "INSERT INTO lan_settings (key, value, updated_at) VALUES ('dns.mode','forward',1)",
        )
        .await;
        let doc = export_whole(&a).await.unwrap();
        let merged = merge_whole(&b.export_json().await.unwrap(), &doc).unwrap();
        b.import_json(&merged).await.unwrap();
        let back = export_whole(&b).await.unwrap();
        assert_eq!(
            whole_hash(&doc),
            whole_hash(&back),
            "{:?}",
            differing_tables(&doc, &back)
        );
        assert_eq!(back["tables"]["nat_rules"][0]["interface_in"], "@wan");
    }
    #[test]
    fn roles_the_receiver_does_not_have_are_listed() {
        let local = json!({"tables":{"interfaces":[{"name":"eth7","role":"lan"}]}});
        let doc = json!({"tables":{
            "nat_rules":[{"interface_in":"@wan"},{"interface_out":"@lan"}],
            "firewall_rules":[{"interface":"@lan,@opt2"},{"interface":"@group:iot"},{"interface":"eth9"}]}});
        assert_eq!(
            missing_roles(&local, &doc),
            vec!["@opt2".to_string(), "@wan".to_string()]
        );
        let ok = json!({"tables":{"nat_rules":[{"interface_in":"@lan"}]}});
        assert!(missing_roles(&local, &ok).is_empty());
    }

    #[test]
    fn what_a_background_task_records_about_its_own_run_is_local() {
        for k in [
            "firewall.geoip.db_updated",
            "firewall.geoip.db_status",
            "insight.asn.db_attempt",
            "ipdb.last_update",
        ] {
            assert!(is_local_key(k), "{k}");
        }
        for k in [
            "firewall.geoip.enabled",
            "dns.forwarders",
            "firewall.default_policy",
        ] {
            assert!(!is_local_key(k), "{k} is configuration");
        }
    }

    #[test]
    fn a_rule_the_product_writes_never_makes_a_role_missing() {
        let local = json!({"tables":{"interfaces":[{"name":"eth7","role":"lan"}]}});
        let doc = json!({"tables":{"firewall_rules":[
            {"origin":"system","interface":"@mgmt"},
            {"origin":"user","interface":"@opt5"}]}});
        assert_eq!(missing_roles(&local, &doc), vec!["@opt5".to_string()]);
    }
}
