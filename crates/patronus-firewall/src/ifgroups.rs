//! Interface groups and interface lists (lane B, docs/FIREWALL-INTERFACES.md).
//!
//! A group (`interface_groups` + `interface_group_members`) is a named list of interfaces, each a
//! device name or a `@role` token. A rule or NAT rule names interfaces in its interface field as a
//! comma separated list of tokens:
//!
//! * `eth1`, `@lan`, `@opt2`, `@mgmt`: as before
//! * `@group:trusted`: every member of the group
//!
//! The applier resolves the list to devices at apply time and renders it as an nft set: a group
//! used alone becomes `iifname @ifgrp_trusted` (the named set, declared once per ruleset), any
//! other list an inline set `iifname { "eth1", "eth2" }`. A token that resolves to nothing (an
//! unassigned role, an unknown or empty group) is dropped with a warning; when nothing is left
//! the rule is skipped -- never widened to "any interface".

use patronus_config::db::PoolWriteExt as _;
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::collections::BTreeMap;

/// Prefix of a group token in an interface field.
pub const GROUP_PREFIX: &str = "@group:";

/// Resolved value of a field that is exactly one group: the nft set reference.
pub const SET_PREFIX: &str = "@ifgrp_";

/// One interface group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceGroup {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Device names or `@role` tokens, in the order given.
    #[serde(default)]
    pub members: Vec<String>,
}

/// nft set name of a group.
pub fn set_name(group: &str) -> String {
    format!("ifgrp_{group}")
}

/// Group names become part of nft set names: a letter, then letters/digits/underscore, at most
/// 24 characters.
pub fn is_valid_group_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 24
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The tokens of an interface field (comma separated, blanks dropped).
pub fn tokens(field: &str) -> Vec<String> {
    field
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// The group a token names, if it is a group token.
pub fn group_of(token: &str) -> Option<&str> {
    token
        .get(..GROUP_PREFIX.len())
        .filter(|p| p.eq_ignore_ascii_case(GROUP_PREFIX))
        .map(|_| &token[GROUP_PREFIX.len()..])
}

/// Validate one token of an interface field (shape only; whether a group exists is checked
/// against the store by [`check_field`]). Returns the normalised token (roles lower-cased).
pub fn check_token(t: &str) -> Result<String> {
    if let Some(g) = group_of(t) {
        if !is_valid_group_name(g) {
            return Err(Error::Config(format!(
                "Invalid interface group {g:?} (a letter, then letters, digits or _; at most 24)"
            )));
        }
        return Ok(format!("{GROUP_PREFIX}{g}"));
    }
    if let Some(role) = t.strip_prefix('@') {
        let role = role.to_ascii_lowercase();
        if role != "mgmt" && !patronus_config::store::is_valid_role(&role) {
            return Err(Error::Config(format!(
                "Invalid interface role {t:?} (@wan, @lan, @optN, @group:NAME)"
            )));
        }
        return Ok(format!("@{role}"));
    }
    if !crate::nftables::is_valid_interface_name(t) {
        return Err(Error::Config(format!("Invalid interface name {t:?}")));
    }
    Ok(t.to_string())
}

/// Validate and normalise a whole interface field. `any`/empty = no restriction (`None`); a
/// list may not contain `any`.
pub fn check_field(s: &str) -> Result<Option<String>> {
    let t = s.trim();
    if t.is_empty() || t.eq_ignore_ascii_case("any") || t.eq_ignore_ascii_case("all") {
        return Ok(None);
    }
    let toks = tokens(t);
    if toks.is_empty() {
        return Ok(None);
    }
    let mut out: Vec<String> = Vec::new();
    for tok in toks {
        if tok.eq_ignore_ascii_case("any") || tok.eq_ignore_ascii_case("all") {
            return Err(Error::Config(
                "Invalid interface list: 'any' cannot be combined with other interfaces".into(),
            ));
        }
        let n = check_token(&tok)?;
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(Some(out.join(",")))
}

/// [`check_field`] plus: every group the field names must exist.
pub async fn check_field_in(store: &ConfigStore, s: &str) -> Result<Option<String>> {
    let f = check_field(s)?;
    if let Some(f) = &f {
        for t in tokens(f) {
            if let Some(g) = group_of(&t) {
                if get(store, g).await?.is_none() {
                    return Err(Error::Config(format!(
                        "Invalid interface: group {g:?} does not exist (Firewall > Interface groups)"
                    )));
                }
            }
        }
    }
    Ok(f)
}

fn db(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Config(patronus_config::db::describe(what, &e))
}

/// Every group, by name.
pub async fn load(store: &ConfigStore) -> Result<Vec<InterfaceGroup>> {
    let rows = sqlx::query("SELECT name, description FROM interface_groups ORDER BY name")
        .fetch_all(store.pool()?)
        .await
        .map_err(db("load interface groups"))?;
    let mut out: Vec<InterfaceGroup> = rows
        .iter()
        .map(|r| InterfaceGroup {
            name: r.get(0),
            description: r.get(1),
            members: Vec::new(),
        })
        .collect();
    let members = sqlx::query(
        "SELECT group_name, member FROM interface_group_members ORDER BY position, member",
    )
    .fetch_all(store.pool()?)
    .await
    .map_err(db("load interface group members"))?;
    for m in members {
        let g: String = m.get(0);
        if let Some(x) = out.iter_mut().find(|x| x.name == g) {
            x.members.push(m.get(1));
        }
    }
    Ok(out)
}

pub async fn get(store: &ConfigStore, name: &str) -> Result<Option<InterfaceGroup>> {
    Ok(load(store).await?.into_iter().find(|g| g.name == name))
}

/// Validate a group as the API receives it (names, members, no nesting).
pub fn validate(g: &InterfaceGroup) -> Result<InterfaceGroup> {
    if !is_valid_group_name(&g.name) {
        return Err(Error::Config(format!(
            "Invalid interface group name {:?} (a letter, then letters, digits or _; at most 24)",
            g.name
        )));
    }
    let mut members = Vec::new();
    for m in &g.members {
        let m = m.trim();
        if m.is_empty() {
            continue;
        }
        if group_of(m).is_some() {
            return Err(Error::Config(
                "Invalid interface group: a group cannot contain another group".into(),
            ));
        }
        let n = check_token(m)?;
        if !members.contains(&n) {
            members.push(n);
        }
    }
    Ok(InterfaceGroup {
        name: g.name.clone(),
        description: g
            .description
            .clone()
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty()),
        members,
    })
}

/// Insert or replace a group (members replaced as a whole), in one transaction.
pub async fn save(store: &ConfigStore, g: &InterfaceGroup) -> Result<()> {
    let g = validate(g)?;
    let mut tx = store
        .pool()?
        .begin_write()
        .await
        .map_err(db("save interface group"))?;
    sqlx::query(
        "INSERT INTO interface_groups (name, description, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(name) DO UPDATE SET description = excluded.description,
             updated_at = excluded.updated_at",
    )
    .bind(&g.name)
    .bind(&g.description)
    .bind(chrono::Utc::now().timestamp())
    .execute(&mut *tx)
    .await
    .map_err(db("save interface group"))?;
    sqlx::query("DELETE FROM interface_group_members WHERE group_name = ?")
        .bind(&g.name)
        .execute(&mut *tx)
        .await
        .map_err(db("save interface group"))?;
    for (i, m) in g.members.iter().enumerate() {
        sqlx::query(
            "INSERT INTO interface_group_members (group_name, member, position) VALUES (?, ?, ?)",
        )
        .bind(&g.name)
        .bind(m)
        .bind(i as i64)
        .execute(&mut *tx)
        .await
        .map_err(db("save interface group"))?;
    }
    tx.commit().await.map_err(db("save interface group"))?;
    Ok(())
}

/// Who refers to group `name`: `rule "x"` / `NAT rule "y"` labels.
pub async fn users(store: &ConfigStore, name: &str) -> Result<Vec<String>> {
    let uses = |f: &Option<String>| {
        f.as_deref().is_some_and(|f| {
            tokens(f)
                .iter()
                .any(|t| group_of(t).is_some_and(|g| g == name))
        })
    };
    let mut out = Vec::new();
    for r in store.load_firewall_rules().await? {
        if uses(&r.interface_in) || uses(&r.interface_out) {
            out.push(format!("rule {:?}", r.name));
        }
    }
    for r in store.load_nat_rules().await? {
        if uses(&r.interface_in) || uses(&r.interface_out) {
            out.push(format!("NAT rule {:?}", r.name));
        }
    }
    Ok(out)
}

/// Delete a group; refused (with the names of the rules) while a rule uses it.
pub async fn delete(store: &ConfigStore, name: &str) -> Result<()> {
    let users = users(store, name).await?;
    if !users.is_empty() {
        return Err(Error::Config(format!(
            "Invalid request: interface group {name} is used by {}; remove it from those first",
            users.join(", ")
        )));
    }
    sqlx::query("DELETE FROM interface_groups WHERE name = ?")
        .bind(name)
        .execute(store.pool()?)
        .await
        .map_err(db("delete interface group"))?;
    Ok(())
}

/// role -> devices (as the applier loads it).
pub type Roles = BTreeMap<String, Vec<String>>;

/// Devices of one non-group token (`@role`, `@mgmt`, a device name); empty = unassigned.
pub fn token_devices(token: &str, roles: &Roles) -> Vec<String> {
    let Some(role) = token.strip_prefix('@') else {
        return vec![token.to_string()];
    };
    let role = role.to_ascii_lowercase();
    let named = |r: &str| roles.get(r).filter(|v| !v.is_empty()).cloned();
    if role == "mgmt" {
        return named("mgmt")
            .or_else(|| named("lan"))
            .or_else(|| named("wan"))
            .unwrap_or_default();
    }
    named(&role).unwrap_or_default()
}

/// Devices of group `name` (members resolved through `roles`).
pub fn group_devices(groups: &[InterfaceGroup], name: &str, roles: &Roles) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(g) = groups.iter().find(|g| g.name == name) {
        for m in &g.members {
            for d in token_devices(m, roles) {
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    out
}

/// The nft sets of every group (declared whether or not a rule uses them, so a rule added later
/// needs no new set and membership changes are one `add element`).
pub fn sets_script(table: &str, groups: &[InterfaceGroup], roles: &Roles) -> String {
    let mut s = String::new();
    for g in groups {
        let n = set_name(&g.name);
        s.push_str(&format!("add set {table} {n} {{ type ifname; }}\n"));
        let devs: Vec<String> = group_devices(groups, &g.name, roles)
            .into_iter()
            .filter(|d| crate::nftables::is_valid_interface_name(d))
            .map(|d| format!("\"{d}\""))
            .collect();
        if !devs.is_empty() {
            s.push_str(&format!(
                "add element {table} {n} {{ {} }}\n",
                devs.join(", ")
            ));
        }
    }
    s
}

/// The result of resolving one interface field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolved {
    /// No restriction (field empty / any).
    Any,
    /// Render one rule per entry (a single role with several interfaces keeps the one rule per
    /// device layout; lists and groups give ONE entry that renders as a set).
    Values(Vec<String>),
    /// Nothing resolves: skip the rule.
    Nothing,
}

/// Resolve an interface field. `missing` collects the tokens that resolved to nothing.
pub fn resolve(
    field: &Option<String>,
    roles: &Roles,
    groups: &[InterfaceGroup],
    missing: &mut Vec<String>,
) -> Resolved {
    let Some(f) = field else {
        return Resolved::Any;
    };
    let toks = tokens(f);
    if toks.is_empty() {
        return Resolved::Any;
    }
    if toks.len() == 1 {
        let t = &toks[0];
        if let Some(g) = group_of(t) {
            if group_devices(groups, g, roles).is_empty() {
                missing.push(t.clone());
                return Resolved::Nothing;
            }
            return Resolved::Values(vec![format!("{SET_PREFIX}{g}")]);
        }
        let devs = token_devices(t, roles);
        if devs.is_empty() {
            missing.push(t.clone());
            return Resolved::Nothing;
        }
        // device or role: one rule per device, as before
        return Resolved::Values(devs);
    }
    let mut devs: Vec<String> = Vec::new();
    for t in &toks {
        let d = match group_of(t) {
            Some(g) => group_devices(groups, g, roles),
            None => token_devices(t, roles),
        };
        if d.is_empty() {
            missing.push(t.clone());
        }
        for x in d {
            if !devs.contains(&x) {
                devs.push(x);
            }
        }
    }
    if devs.is_empty() {
        Resolved::Nothing
    } else {
        Resolved::Values(vec![devs.join(",")])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles() -> Roles {
        let mut r = Roles::new();
        r.insert("lan".into(), vec!["eth1".into()]);
        r.insert("wan".into(), vec!["eth0".into()]);
        r.insert("opt1".into(), vec!["eth2".into()]);
        r
    }

    fn trusted() -> Vec<InterfaceGroup> {
        vec![InterfaceGroup {
            name: "trusted".into(),
            description: None,
            members: vec![
                "@lan".into(),
                "@opt1".into(),
                "vlan10".into(),
                "@opt9".into(),
            ],
        }]
    }

    #[test]
    fn fields_are_validated_and_normalised() {
        assert_eq!(check_field("any").unwrap(), None);
        assert_eq!(check_field("").unwrap(), None);
        assert_eq!(
            check_field("@LAN, @wan ,eth3,@lan").unwrap().as_deref(),
            Some("@lan,@wan,eth3")
        );
        assert_eq!(
            check_field("@group:trusted").unwrap().as_deref(),
            Some("@group:trusted")
        );
        assert!(check_field("@lan,any").is_err());
        assert!(check_field("@dmz").is_err());
        assert!(check_field("@group:9x").is_err());
        assert!(check_field("eth0\" accept #").is_err());
        assert!(check_field("@lan,eth0\"x").is_err());
    }

    #[test]
    fn a_group_resolves_to_its_devices_and_skips_unassigned_members() {
        let g = trusted();
        assert_eq!(
            group_devices(&g, "trusted", &roles()),
            vec!["eth1", "eth2", "vlan10"]
        );
        let mut miss = Vec::new();
        assert_eq!(
            resolve(&Some("@group:trusted".into()), &roles(), &g, &mut miss),
            Resolved::Values(vec!["@ifgrp_trusted".into()])
        );
        assert!(miss.is_empty());
        let sets = sets_script("inet patronus", &g, &roles());
        assert!(sets.contains("add set inet patronus ifgrp_trusted { type ifname; }"));
        assert!(sets.contains(
            "add element inet patronus ifgrp_trusted { \"eth1\", \"eth2\", \"vlan10\" }"
        ));
    }

    #[test]
    fn lists_make_one_set_and_unassigned_tokens_never_widen() {
        let g = trusted();
        let mut miss = Vec::new();
        assert_eq!(
            resolve(&Some("@lan,@wan".into()), &roles(), &g, &mut miss),
            Resolved::Values(vec!["eth1,eth0".into()])
        );
        assert!(miss.is_empty());
        // one assigned, one not: the rule narrows to the assigned one and says so
        let mut miss = Vec::new();
        assert_eq!(
            resolve(&Some("@lan,@opt7".into()), &roles(), &g, &mut miss),
            Resolved::Values(vec!["eth1".into()])
        );
        assert_eq!(miss, vec!["@opt7"]);
        // nothing assigned: skipped
        let mut miss = Vec::new();
        assert_eq!(
            resolve(&Some("@opt7,@group:gone".into()), &roles(), &g, &mut miss),
            Resolved::Nothing
        );
        assert_eq!(miss.len(), 2);
        // a single role keeps one rule per device
        let mut r = roles();
        r.insert("lan".into(), vec!["eth1".into(), "eth5".into()]);
        assert_eq!(
            resolve(&Some("@lan".into()), &r, &g, &mut Vec::new()),
            Resolved::Values(vec!["eth1".into(), "eth5".into()])
        );
        assert_eq!(resolve(&None, &r, &g, &mut Vec::new()), Resolved::Any);
    }

    #[tokio::test]
    async fn groups_round_trip_and_a_group_in_use_cannot_be_deleted() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        let g = InterfaceGroup {
            name: "trusted".into(),
            description: Some("lan + opt1".into()),
            members: vec!["@lan".into(), "@opt1".into()],
        };
        save(&s, &g).await.unwrap();
        assert_eq!(load(&s).await.unwrap(), vec![g.clone()]);
        // replace members
        let mut g2 = g.clone();
        g2.members = vec!["eth9".into()];
        save(&s, &g2).await.unwrap();
        assert_eq!(get(&s, "trusted").await.unwrap().unwrap().members, ["eth9"]);
        assert!(save(
            &s,
            &InterfaceGroup {
                name: "bad name".into(),
                description: None,
                members: vec![]
            }
        )
        .await
        .is_err());
        assert!(check_field_in(&s, "@group:nope").await.is_err());
        assert!(check_field_in(&s, "@group:trusted").await.is_ok());
        let mut rule = patronus_core::types::FirewallRule::new(
            "block trusted".into(),
            patronus_core::types::ChainType::Forward,
            patronus_core::types::FirewallAction::Drop,
        );
        rule.interface_in = Some("@wan,@group:trusted".into());
        s.save_firewall_rule(&rule).await.unwrap();
        let e = delete(&s, "trusted").await.unwrap_err().to_string();
        assert!(e.contains("is used by rule \"block trusted\""), "{e}");
        assert!(get(&s, "trusted").await.unwrap().is_some());
    }
}
