//! `patronus firewall rule ...` and `patronus firewall nat ...`: the Rules and NAT tabs of the
//! Firewall page from the command line.
//!
//! No logic of its own: every change goes through `patronus_firewall::rule_admin::RuleAdmin`, the
//! same code the web page's `FirewallManager` uses (parsing, the allowed values, the nftables
//! check before anything is stored, config history, load, undo when the load fails). A command
//! that changes something says what it changed; a repeat that would change nothing says so.

use super::apply::open_store;
use crate::areas::firewall::{
    NatAdd, NatCommands, NatEdit, OutboundCommands, RuleAdd, RuleCommands, RuleEdit,
};
use patronus_config::{Applier, ConfigStore, DryGuard, RuleOrigin};
use patronus_firewall::hit_store;
use patronus_firewall::rule_admin::{
    self as ra, AllowAbove, FirewallRule, FirewallRuleView, Move, NatRule, NatRuleView, RuleAdmin,
};
use std::path::PathBuf;
use std::sync::Arc;

/// `--output table|json` of every list and show command.
pub const OUTPUT_TABLE: &str = "table";
pub const OUTPUT_JSON: &str = "json";
pub const OUTPUT_FORMATS: &[&str] = &[OUTPUT_TABLE, OUTPUT_JSON];

fn firewall_applier() -> Arc<dyn Applier> {
    Arc::new(DryGuard(Arc::new(patronus_firewall::FirewallApplier)))
}

/// Say what to do next when an error does not.
fn explain(e: anyhow::Error, what: &str) -> anyhow::Error {
    let m = e.to_string();
    if m.contains("not found") {
        anyhow::anyhow!("{m}. See `patronus firewall {what} list` for the ids")
    } else if m.starts_with("failed to apply") {
        anyhow::anyhow!(
            "{m}. Nothing was changed: the stored rules are back as they were. \
             Fix the rule and run the command again"
        )
    } else {
        e
    }
}

fn dash(s: &str) -> &str {
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

/// One rule in words: `accept tcp 631 from @lan to 192.168.10.20 (forward)`.
fn describe(r: &FirewallRuleView) -> String {
    let svc = if r.port == ra::ANY {
        r.protocol.clone()
    } else {
        format!("{} {}", r.protocol, r.port)
    };
    format!(
        "{} {} from {} to {} ({})",
        r.action.to_ascii_lowercase(),
        svc,
        r.source,
        r.destination,
        r.chain
    )
}

fn describe_nat(r: &NatRuleView) -> String {
    format!("{} on {} -> {}", r.rule_type, r.interface, dash(&r.target))
}

fn parse_expiry(t: &str) -> anyhow::Result<i64> {
    patronus_firewall::expiry::parse_duration(&serde_json::Value::String(t.to_string()))
        .map_err(|e| anyhow::anyhow!("{e}"))
}

async fn position(admin: &RuleAdmin<'_>, id: u32) -> anyhow::Result<Option<usize>> {
    Ok(admin
        .list_rules()
        .await?
        .iter()
        .position(|r| r.id == id)
        .map(|p| p + 1))
}

fn changes(old: &serde_json::Value, new: &serde_json::Value) -> Vec<String> {
    let (Some(o), Some(n)) = (old.as_object(), new.as_object()) else {
        return Vec::new();
    };
    n.iter()
        .filter(|(k, v)| o.get(*k) != Some(v))
        .filter(|(k, _)| {
            !matches!(
                k.as_str(),
                "origin"
                    | "protocol_display"
                    | "source_display"
                    | "destination_display"
                    | "port_display"
                    | "interface_display"
                    | "family_display"
                    | "can_add_ipv6"
            )
        })
        .map(|(k, v)| {
            let was = o.get(k).cloned().unwrap_or_default();
            format!("{k}: {} -> {}", plain(&was), plain(v))
        })
        .collect()
}

fn plain(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => format!("{s:?}"),
        o => o.to_string(),
    }
}

pub async fn rule(action: RuleCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    rule_on(action, &store, firewall_applier().as_ref()).await
}

/// The command over a given store and applier (the tests give them a fake one).
pub async fn rule_on(
    action: RuleCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        RuleCommands::List { output } => rule_list(&admin, &output).await,
        RuleCommands::Add(a) => rule_add(&admin, a).await,
        RuleCommands::Edit(e) => rule_edit(&admin, e).await,
        RuleCommands::Delete { id } => {
            let Some(old) = admin.get_rule(id).await? else {
                anyhow::bail!("rule {id} not found. See `patronus firewall rule list` for the ids");
            };
            admin
                .delete_rule(id)
                .await
                .map_err(|e| explain(e, "rule"))?;
            println!(
                "Rule {id} deleted and the firewall reloaded: {} ({})",
                old.name,
                describe(&old)
            );
            Ok(())
        }
        RuleCommands::Move { id, to, above } => rule_move(&admin, id, to, above).await,
        RuleCommands::Hits { output } => rule_hits(&admin, store, &output).await,
        RuleCommands::AllowAbove(a) => {
            let secs = a.expires_in.as_deref().map(parse_expiry).transpose()?;
            let Some(target) = admin
                .list_rules()
                .await?
                .into_iter()
                .find(|r| r.id == a.above)
            else {
                anyhow::bail!(
                    "rule {} not found. See `patronus firewall rule list` for the ids",
                    a.above
                );
            };
            let spec = AllowAbove {
                above: a.above,
                name: a.name,
                source: a.source,
                destination: a.destination,
                protocol: a.protocol,
                port: a.port,
                chain: a.chain,
                interface: a.interface,
                expires_in: None,
            }
            .rule(&target);
            let (id, at) = admin
                .add_rule_expiring(spec, secs)
                .await
                .map_err(|e| explain(e, "rule"))?;
            announce_added(&admin, id, at).await
        }
    }
}

async fn announce_added(admin: &RuleAdmin<'_>, id: u32, at: Option<i64>) -> anyhow::Result<()> {
    let r = admin
        .get_rule(id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("rule {id} was added but cannot be read back"))?;
    let pos = position(admin, id).await?;
    println!(
        "Rule {id} added as number {} in the list and the firewall reloaded: {} ({})",
        pos.map(|p| p.to_string()).unwrap_or_else(|| "?".into()),
        r.name,
        describe(&r)
    );
    if let Some(at) = at {
        println!("It removes itself at {}", when(at));
    }
    Ok(())
}

fn when(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| at.to_string())
}

async fn rule_list(admin: &RuleAdmin<'_>, output: &str) -> anyhow::Result<()> {
    let rules = admin.list_rules_json().await?;
    if output == OUTPUT_JSON {
        println!("{}", serde_json::to_string_pretty(&rules)?);
        return Ok(());
    }
    if rules.is_empty() {
        println!("No firewall rules yet. Add one with `patronus firewall rule add`.");
        return Ok(());
    }
    println!(
        "{:>4}  {:<3}  {:<7}  {:<8}  {:<12}  {:<44}  NAME",
        "ID", "ON", "ACTION", "CHAIN", "WHERE", "FROM -> TO SERVICE"
    );
    for v in rules {
        let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
        let svc = if s("port") == ra::ANY {
            s("protocol")
        } else {
            format!("{} {}", s("protocol"), s("port"))
        };
        let mut name = s("name");
        if s("origin") == "system" {
            name.push_str("  (protected)");
        }
        if let Some(left) = v["expires_in"].as_i64() {
            name.push_str(&format!("  (removes itself in {left}s)"));
        }
        println!(
            "{:>4}  {:<3}  {:<7}  {:<8}  {:<12}  {:<44}  {}",
            v["id"],
            if v["enabled"].as_bool().unwrap_or(false) {
                "on"
            } else {
                "off"
            },
            s("action"),
            s("chain"),
            s("interface_display"),
            format!("{} -> {} {}", s("source"), s("destination"), svc),
            name
        );
    }
    Ok(())
}

async fn rule_add(admin: &RuleAdmin<'_>, a: RuleAdd) -> anyhow::Result<()> {
    let secs = a.expires_in.as_deref().map(parse_expiry).transpose()?;
    let spec = FirewallRule {
        id: None,
        name: Some(a.name),
        chain: Some(a.chain),
        action: a.action,
        interface: a.interface,
        interface_out: a.interface_out,
        direction: a.direction,
        protocol: a.protocol,
        source: a.source,
        destination: a.destination,
        port: a.port,
        description: a.description,
        enabled: !a.disabled,
        log: a.log,
        schedule: a.schedule,
        ip_version: a.ip_version,
        icmp_type: a.icmp_type,
        gateway: a.gateway,
        before: a.before,
        expires_in: None,
    };
    let (id, at) = admin
        .add_rule_expiring(spec, secs)
        .await
        .map_err(|e| explain(e, "rule"))?;
    announce_added(admin, id, at).await
}

async fn rule_edit(admin: &RuleAdmin<'_>, e: RuleEdit) -> anyhow::Result<()> {
    let id = e.id;
    let Some(old) = admin.get_rule(id).await? else {
        anyhow::bail!("rule {id} not found. See `patronus firewall rule list` for the ids");
    };
    let secs = e.expires_in.as_deref().map(parse_expiry).transpose()?;
    let mut spec = old.to_spec();
    if let Some(v) = e.name {
        spec.name = Some(v);
    }
    if let Some(v) = e.action {
        spec.action = v;
    }
    if let Some(v) = e.chain {
        spec.chain = Some(v);
    }
    if let Some(v) = e.interface {
        spec.interface = v;
    }
    if let Some(v) = e.interface_out {
        spec.interface_out = Some(v);
    }
    if let Some(v) = e.direction {
        spec.direction = Some(v);
    }
    if let Some(v) = e.protocol {
        spec.protocol = v;
    }
    if let Some(v) = e.source {
        spec.source = v;
    }
    if let Some(v) = e.destination {
        spec.destination = v;
    }
    if let Some(v) = e.port {
        spec.port = v;
    }
    if let Some(v) = e.description {
        spec.description = v;
    }
    if e.enable {
        spec.enabled = true;
    }
    if e.disable {
        spec.enabled = false;
    }
    if e.log {
        spec.log = true;
    }
    if e.no_log {
        spec.log = false;
    }
    if let Some(v) = e.schedule {
        spec.schedule = Some(v);
    }
    if let Some(v) = e.ip_version {
        spec.ip_version = Some(v);
    }
    if let Some(v) = e.icmp_type {
        spec.icmp_type = Some(v);
    }
    if let Some(v) = e.gateway {
        spec.gateway = Some(v);
    }
    // what the rule would look like: compare through the same translation the store gets
    let before = serde_json::to_value(&spec)?;
    let unchanged_spec = before == serde_json::to_value(old.to_spec())?;
    let mut said = false;
    if !unchanged_spec {
        let new_core =
            RuleAdmin::rule_to_core(Some(u64::from(id)), &spec).map_err(|e| explain(e, "rule"))?;
        let old_core = RuleAdmin::rule_to_core(Some(u64::from(id)), &old.to_spec())?;
        if serde_json::to_value(&new_core)? != serde_json::to_value(&old_core)? {
            admin
                .update_rule(id, spec)
                .await
                .map_err(|e| explain(e, "rule"))?;
            let new = admin
                .get_rule(id)
                .await?
                .ok_or_else(|| anyhow::anyhow!("rule {id} vanished after the change"))?;
            println!("Rule {id} changed and the firewall reloaded:");
            for c in changes(&serde_json::to_value(&old)?, &serde_json::to_value(&new)?) {
                println!("  {c}");
            }
            said = true;
        }
    }
    if secs.is_some() || e.no_expiry {
        let at = admin
            .set_expiry(id, secs)
            .await
            .map_err(|e| explain(e, "rule"))?;
        match at {
            Some(at) => println!("Rule {id} removes itself at {}", when(at)),
            None => println!("Rule {id} no longer removes itself"),
        }
        said = true;
    }
    if !said {
        println!("Rule {id} already has these settings: nothing changed");
    }
    Ok(())
}

async fn rule_move(
    admin: &RuleAdmin<'_>,
    id: u32,
    to: Option<String>,
    above: Option<u32>,
) -> anyhow::Result<()> {
    let list = admin.list_rules().await?;
    if !list.iter().any(|r| r.id == id) {
        anyhow::bail!("rule {id} not found. See `patronus firewall rule list` for the ids");
    }
    let movable = |r: &&FirewallRuleView| r.origin != RuleOrigin::System.as_str();
    let before: Vec<u32> = list.iter().filter(movable).map(|r| r.id).collect();
    let (after, how): (Vec<u32>, String) = if let Some(t) = above {
        if t == id {
            anyhow::bail!("rule {id} cannot go above itself");
        }
        let mut v = before.clone();
        v.retain(|i| *i != id);
        let Some(at) = v.iter().position(|i| *i == t) else {
            anyhow::bail!(
                "rule {t} is not a movable rule (it is missing or a protected rule that stays first). \
                 See `patronus firewall rule list`"
            );
        };
        v.insert(at, id);
        (v, format!("just above rule {t}"))
    } else {
        let dir = Move::parse(to.as_deref().unwrap_or_default())?;
        let Some(pos) = before.iter().position(|i| *i == id) else {
            anyhow::bail!(
                "rule {id} is a protected rule (it keeps you able to reach this router): it stays first"
            );
        };
        let mut v = before.clone();
        let r = v.remove(pos);
        let at = match dir {
            Move::Up => pos.saturating_sub(1),
            Move::Down => (pos + 1).min(v.len()),
            Move::Top => 0,
            Move::Bottom => v.len(),
        };
        v.insert(at, r);
        (v, format!("{dir:?}").to_ascii_lowercase())
    };
    if after == before {
        println!("Rule {id} is already there ({how}): nothing changed");
        return Ok(());
    }
    admin
        .reorder(after.iter().map(|i| u64::from(*i)).collect())
        .await
        .map_err(|e| explain(e, "rule"))?;
    println!(
        "Rule {id} moved ({how}); it is now number {} in the list and the firewall reloaded",
        position(admin, id).await?.unwrap_or(0)
    );
    Ok(())
}

/// `firewall rule hits`: the counters the web page shows in its Hits column (same stored numbers).
async fn rule_hits(admin: &RuleAdmin<'_>, store: &ConfigStore, output: &str) -> anyhow::Result<()> {
    let all = hit_store::read(store).await?;
    let since = all.values().map(|h| h.since).min();
    if output == OUTPUT_JSON {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({ "since": since, "rules": all }))?
        );
        return Ok(());
    }
    let rules = admin.list_rules().await?;
    let nat = admin.list_nat_rules().await?;
    if all.is_empty() {
        println!(
            "No hit counts yet: they are collected while the web service runs. \
             Start it with `patronus web`, or look again in a minute."
        );
        return Ok(());
    }
    println!(
        "Hit counts are totals{}.",
        since
            .map(|s| format!(" since {}", when(s)))
            .unwrap_or_default()
    );
    println!(
        "{:>5}  {:>12}  {:>14}  {:<24}  NAME",
        "RULE", "MATCHED", "BYTES", "LAST MATCH"
    );
    let line = |label: String, name: &str, h: Option<hit_store::Hit>| {
        let (p, b, last) = match h {
            Some(h) => (
                h.packets.to_string(),
                h.bytes.to_string(),
                h.last_hit.map(when).unwrap_or_else(|| "never".into()),
            ),
            None => ("-".into(), "-".into(), "-".into()),
        };
        println!("{label:>5}  {p:>12}  {b:>14}  {last:<24}  {name}");
    };
    for r in &rules {
        line(
            r.id.to_string(),
            &r.name,
            hit_store::for_rule(&all, u64::from(r.id), false),
        );
    }
    for r in &nat {
        line(
            format!("nat {}", r.id),
            &r.name,
            hit_store::for_rule(&all, u64::from(r.id), true),
        );
    }
    Ok(())
}

async fn nat_edit(admin: &RuleAdmin<'_>, e: NatEdit) -> anyhow::Result<()> {
    let id = e.id;
    let Some(old) = admin.get_nat_rule(id).await? else {
        anyhow::bail!("NAT rule {id} not found. See `patronus firewall nat list` for the ids");
    };
    let old_spec = old.to_spec();
    let mut spec = old_spec.clone();
    if let Some(v) = e.name {
        spec.name = Some(v);
    }
    if let Some(v) = e.target {
        spec.target = v;
    }
    if let Some(v) = e.interface {
        spec.interface = v;
    }
    if let Some(v) = e.description {
        spec.description = v;
    }
    if let Some(v) = e.source {
        spec.source = v;
    }
    if let Some(v) = e.destination {
        spec.destination = v;
    }
    if let Some(v) = e.protocol {
        spec.protocol = Some(v);
    }
    if let Some(v) = e.external_port {
        spec.external_port = Some(v);
    }
    if let Some(v) = e.external_address {
        spec.external_address = Some(v);
    }
    if e.reflection {
        spec.reflection = true;
    }
    if e.no_reflection {
        spec.reflection = false;
    }
    if e.enable {
        spec.enabled = true;
    }
    if e.disable {
        spec.enabled = false;
    }
    // compare through the same translation the store gets: a spelling that stores the same thing is no change
    let new_core = admin
        .nat_to_core(Some(u64::from(id)), &spec)
        .await
        .map_err(|e| explain(e, "nat"))?;
    let old_core = admin.nat_to_core(Some(u64::from(id)), &old_spec).await?;
    if serde_json::to_value(&new_core)? == serde_json::to_value(&old_core)? {
        println!("NAT rule {id} already has these settings: nothing changed");
        return Ok(());
    }
    admin
        .update_nat_rule(id, spec)
        .await
        .map_err(|e| explain(e, "nat"))?;
    let new = admin
        .get_nat_rule(id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("NAT rule {id} vanished after the change"))?;
    println!("NAT rule {id} changed and the firewall reloaded:");
    for c in changes(&serde_json::to_value(&old)?, &serde_json::to_value(&new)?) {
        println!("  {c}");
    }
    Ok(())
}

pub async fn nat(action: NatCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    nat_on(action, &store, firewall_applier().as_ref()).await
}

/// The command over a given store and applier (the tests give them a fake one).
pub async fn nat_on(
    action: NatCommands,
    store: &ConfigStore,
    applier: &dyn Applier,
) -> anyhow::Result<()> {
    let admin = RuleAdmin::new(store, applier, "cli");
    match action {
        NatCommands::List { output } => nat_list(&admin, &output).await,
        NatCommands::Add(a) => nat_add(&admin, a).await,
        NatCommands::Edit(e) => nat_edit(&admin, e).await,
        NatCommands::Delete { id } => {
            let Some(old) = admin.get_nat_rule(id).await? else {
                anyhow::bail!(
                    "NAT rule {id} not found. See `patronus firewall nat list` for the ids"
                );
            };
            admin
                .delete_nat_rule(id)
                .await
                .map_err(|e| explain(e, "nat"))?;
            println!(
                "NAT rule {id} deleted and the firewall reloaded: {}",
                describe_nat(&old)
            );
            Ok(())
        }
        NatCommands::Outbound { action } => outbound(&admin, action).await,
    }
}

async fn nat_list(admin: &RuleAdmin<'_>, output: &str) -> anyhow::Result<()> {
    let rules = admin.list_nat_rules().await?;
    if output == OUTPUT_JSON {
        println!("{}", serde_json::to_string_pretty(&rules)?);
        return Ok(());
    }
    if rules.is_empty() {
        println!("No port forwards or NAT rules yet. Add one with `patronus firewall nat add`.");
        return Ok(());
    }
    println!(
        "{:>4}  {:<3}  {:<10}  {:<10}  {:<20}  {:<24}  NAME",
        "ID", "ON", "TYPE", "WHERE", "FROM -> TO", "SERVICE -> TARGET"
    );
    for r in rules {
        let svc = match (r.protocol.as_str(), r.external_port.as_str()) {
            (p, ra::ANY) => p.to_string(),
            (p, port) => format!("{p} {port}"),
        };
        println!(
            "{:>4}  {:<3}  {:<10}  {:<10}  {:<20}  {:<24}  {}",
            r.id,
            if r.enabled { "on" } else { "off" },
            r.rule_type,
            r.interface,
            format!("{} -> {}", r.source, r.destination),
            format!("{svc} -> {}", dash(&r.target)),
            r.name
        );
    }
    Ok(())
}

async fn nat_add(admin: &RuleAdmin<'_>, a: NatAdd) -> anyhow::Result<()> {
    let masq = a.rule_type.eq_ignore_ascii_case("MASQUERADE");
    let target = match (a.target, masq) {
        (Some(t), _) => t,
        (None, true) => ra::MASQUERADE_TARGET.to_string(),
        (None, false) => anyhow::bail!(
            "a {} rule needs --target (the inside address, or address:port for a port forward)",
            a.rule_type
        ),
    };
    let spec = NatRule {
        id: None,
        name: a.name,
        rule_type: a.rule_type,
        interface: a.interface,
        source: a.source,
        destination: a.destination,
        target,
        description: a.description,
        enabled: !a.disabled,
        protocol: a.protocol,
        external_port: a.external_port,
        external_address: a.external_address,
        reflection: a.reflection,
    };
    let id = admin
        .add_nat_rule(spec)
        .await
        .map_err(|e| explain(e, "nat"))?;
    let r = admin
        .get_nat_rule(id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("NAT rule {id} was added but cannot be read back"))?;
    println!(
        "NAT rule {id} added and the firewall reloaded: {} ({})",
        r.name,
        describe_nat(&r)
    );
    Ok(())
}

async fn outbound(admin: &RuleAdmin<'_>, action: OutboundCommands) -> anyhow::Result<()> {
    match action {
        OutboundCommands::Show { output } => {
            let mode = admin.outbound_mode().await?;
            let ifs = admin.auto_nat_interfaces().await?;
            if output == OUTPUT_JSON {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "mode": mode.as_str(),
                        "automatic_interfaces": ifs,
                    }))?
                );
            } else {
                println!("Outbound NAT mode: {}", mode.as_str());
                println!(
                    "Ports it covers automatically: {}",
                    if ifs.is_empty() {
                        "none".to_string()
                    } else {
                        ifs.join(", ")
                    }
                );
            }
            Ok(())
        }
        OutboundCommands::Set { mode } => {
            let old = admin.outbound_mode().await?;
            if old.as_str() == mode {
                println!("Outbound NAT mode is already {mode}: nothing changed");
                return Ok(());
            }
            admin
                .set_outbound_mode(&mode)
                .await
                .map_err(|e| explain(e, "nat"))?;
            println!(
                "Outbound NAT mode changed from {} to {mode} and the firewall reloaded",
                old.as_str()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::areas::firewall::{NatAdd, RuleAllowAbove};
    use patronus_config::applier::{ApplyReport, Phase};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    struct Fake {
        fail: AtomicBool,
    }

    #[async_trait::async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "firewall"
        }
        fn phase(&self) -> Phase {
            Phase::Firewall
        }
        async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(patronus_core::Error::Firewall("nft says no".into()));
            }
            Ok(ApplyReport::default())
        }
        async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
    }

    fn add(name: &str, port: &str) -> RuleAdd {
        RuleAdd {
            name: name.into(),
            action: "drop".into(),
            chain: "forward".into(),
            interface: "@lan".into(),
            interface_out: None,
            direction: None,
            protocol: "tcp".into(),
            source: ra::ANY.into(),
            destination: ra::ANY.into(),
            port: port.into(),
            description: String::new(),
            disabled: false,
            log: false,
            schedule: None,
            ip_version: None,
            icmp_type: None,
            gateway: None,
            before: None,
            expires_in: None,
        }
    }

    fn edit(id: u32) -> RuleEdit {
        RuleEdit {
            id,
            name: None,
            action: None,
            chain: None,
            interface: None,
            interface_out: None,
            direction: None,
            protocol: None,
            source: None,
            destination: None,
            port: None,
            description: None,
            enable: false,
            disable: false,
            log: false,
            no_log: false,
            schedule: None,
            ip_version: None,
            icmp_type: None,
            gateway: None,
            expires_in: None,
            no_expiry: false,
        }
    }

    async fn ids(store: &ConfigStore, fake: &Fake) -> Vec<(u32, String)> {
        RuleAdmin::new(store, fake, "cli")
            .list_rules()
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.id, format!("{}:{}:{}", r.name, r.port, r.enabled)))
            .collect()
    }

    #[tokio::test]
    async fn rule_add_edit_move_delete_change_the_store() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        rule_on(RuleCommands::Add(add("a", "80")), &store, &fake)
            .await
            .unwrap();
        rule_on(RuleCommands::Add(add("b", "81")), &store, &fake)
            .await
            .unwrap();
        assert_eq!(ids(&store, &fake).await.len(), 2);
        let first = ids(&store, &fake).await[0].0;
        let second = ids(&store, &fake).await[1].0;

        let mut e = edit(first);
        e.port = Some("8080".into());
        e.disable = true;
        rule_on(RuleCommands::Edit(e), &store, &fake).await.unwrap();
        assert_eq!(ids(&store, &fake).await[0].1, "a:8080:false");

        // the same change again changes nothing (and says so)
        let mut e = edit(first);
        e.port = Some("8080".into());
        rule_on(RuleCommands::Edit(e), &store, &fake).await.unwrap();
        assert_eq!(ids(&store, &fake).await[0].1, "a:8080:false");

        rule_on(
            RuleCommands::Move {
                id: second,
                to: Some("top".into()),
                above: None,
            },
            &store,
            &fake,
        )
        .await
        .unwrap();
        assert_eq!(ids(&store, &fake).await[0].0, second);
        rule_on(
            RuleCommands::Move {
                id: second,
                to: None,
                above: Some(first),
            },
            &store,
            &fake,
        )
        .await
        .unwrap();
        assert_eq!(ids(&store, &fake).await[0].0, second);

        rule_on(RuleCommands::Delete { id: first }, &store, &fake)
            .await
            .unwrap();
        assert_eq!(ids(&store, &fake).await.len(), 1);
    }

    #[tokio::test]
    async fn a_rule_that_cannot_be_loaded_is_not_kept_and_the_error_says_what_to_do() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        fake.fail.store(true, Ordering::SeqCst);
        let e = rule_on(RuleCommands::Add(add("a", "80")), &store, &fake)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("Nothing was changed") && e.contains("run the command again"),
            "{e}"
        );
        assert!(ids(&store, &fake).await.is_empty());
    }

    #[tokio::test]
    async fn bad_input_and_unknown_ids_are_refused_with_the_allowed_values_or_the_way_on() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        let mut bad = add("a", "80");
        bad.action = "bogus".into();
        let e = rule_on(RuleCommands::Add(bad), &store, &fake)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("accept, drop or reject"), "{e}");
        let mut bad = add("a", "99999");
        bad.port = "99999".into();
        assert!(rule_on(RuleCommands::Add(bad), &store, &fake)
            .await
            .is_err());
        let mut late = add("a", "80");
        late.expires_in = Some("soon".into());
        let e = rule_on(RuleCommands::Add(late), &store, &fake)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("expires_in"), "{e}");
        for r in [
            rule_on(RuleCommands::Delete { id: 42 }, &store, &fake).await,
            rule_on(RuleCommands::Edit(edit(42)), &store, &fake).await,
            rule_on(
                RuleCommands::Move {
                    id: 42,
                    to: Some("up".into()),
                    above: None,
                },
                &store,
                &fake,
            )
            .await,
        ] {
            let e = r.unwrap_err().to_string();
            assert!(
                e.contains("not found") && e.contains("patronus firewall rule list"),
                "{e}"
            );
        }
        assert!(ids(&store, &fake).await.is_empty());
    }

    #[tokio::test]
    async fn allow_above_and_expiry_work_from_the_command_line() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        rule_on(RuleCommands::Add(add("block", "80")), &store, &fake)
            .await
            .unwrap();
        let block = ids(&store, &fake).await[0].0;
        rule_on(
            RuleCommands::AllowAbove(RuleAllowAbove {
                above: block,
                name: Some("allow-one".into()),
                source: Some("192.0.2.5".into()),
                destination: None,
                protocol: None,
                port: None,
                chain: None,
                interface: None,
                expires_in: Some("2h".into()),
            }),
            &store,
            &fake,
        )
        .await
        .unwrap();
        let list = ids(&store, &fake).await;
        assert_eq!(list.len(), 2);
        assert!(list[0].1.starts_with("allow-one"), "{list:?}");
        let admin = RuleAdmin::new(&store, &fake, "cli");
        let json = admin.list_rules_json().await.unwrap();
        assert!(json[0]["expires_at"].as_i64().is_some());
        let mut e = edit(list[0].0);
        e.no_expiry = true;
        rule_on(RuleCommands::Edit(e), &store, &fake).await.unwrap();
        assert!(admin.list_rules_json().await.unwrap()[0]
            .get("expires_at")
            .is_none());
    }

    fn nat_add(rule_type: &str, target: Option<&str>) -> NatAdd {
        NatAdd {
            rule_type: rule_type.into(),
            target: target.map(String::from),
            interface: "@wan".into(),
            name: None,
            description: String::new(),
            source: ra::ANY.into(),
            destination: ra::ANY.into(),
            protocol: Some("tcp".into()),
            external_port: Some("8022".into()),
            external_address: None,
            reflection: false,
            disabled: false,
        }
    }

    #[tokio::test]
    async fn nat_add_delete_and_outbound_mode() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        let admin = RuleAdmin::new(&store, &fake, "cli");
        nat_on(
            NatCommands::Add(nat_add("DNAT", Some("192.0.2.5:22"))),
            &store,
            &fake,
        )
        .await
        .unwrap();
        let id = admin.list_nat_rules().await.unwrap()[0].id;
        // a port forward without a target is a usage problem, said in words
        let e = nat_on(NatCommands::Add(nat_add("DNAT", None)), &store, &fake)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("--target"), "{e}");
        nat_on(NatCommands::Delete { id }, &store, &fake)
            .await
            .unwrap();
        assert!(admin.list_nat_rules().await.unwrap().is_empty());
        let e = nat_on(NatCommands::Delete { id }, &store, &fake)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("not found") && e.contains("patronus firewall nat list"),
            "{e}"
        );
        nat_on(
            NatCommands::Outbound {
                action: OutboundCommands::Set {
                    mode: "manual".into(),
                },
            },
            &store,
            &fake,
        )
        .await
        .unwrap();
        assert_eq!(admin.outbound_mode().await.unwrap().as_str(), "manual");
    }

    fn nat_edit_args(id: u32) -> NatEdit {
        NatEdit {
            id,
            name: None,
            target: None,
            interface: None,
            description: None,
            source: None,
            destination: None,
            protocol: None,
            external_port: None,
            external_address: None,
            reflection: false,
            no_reflection: false,
            enable: false,
            disable: false,
        }
    }

    #[tokio::test]
    async fn nat_edit_changes_only_what_is_given_and_a_repeat_changes_nothing() {
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        let admin = RuleAdmin::new(&store, &fake, "cli");
        nat_on(
            NatCommands::Add(nat_add("DNAT", Some("192.0.2.5:22"))),
            &store,
            &fake,
        )
        .await
        .unwrap();
        let id = admin.list_nat_rules().await.unwrap()[0].id;

        let mut e = nat_edit_args(id);
        e.target = Some("192.0.2.6:2222".into());
        e.disable = true;
        nat_on(NatCommands::Edit(e), &store, &fake).await.unwrap();
        let r = admin.get_nat_rule(id).await.unwrap().unwrap();
        assert_eq!(r.target, "192.0.2.6:2222");
        assert!(!r.enabled);
        // what was not given stays
        assert_eq!(
            (r.protocol.as_str(), r.external_port.as_str()),
            ("tcp", "8022")
        );
        assert_eq!(r.interface_raw, "@wan");

        // the same edit again stores the same thing: nothing is rewritten
        let before = serde_json::to_value(&r).unwrap();
        let mut e = nat_edit_args(id);
        e.target = Some("192.0.2.6:2222".into());
        nat_on(NatCommands::Edit(e), &store, &fake).await.unwrap();
        let after = serde_json::to_value(admin.get_nat_rule(id).await.unwrap().unwrap()).unwrap();
        assert_eq!(before, after);

        // a bad value is refused, the rule stays as it was
        let mut e = nat_edit_args(id);
        e.target = Some("not an address".into());
        assert!(nat_on(NatCommands::Edit(e), &store, &fake).await.is_err());
        assert_eq!(
            admin.get_nat_rule(id).await.unwrap().unwrap().target,
            "192.0.2.6:2222"
        );

        // an unknown id says what to do
        let e = nat_on(NatCommands::Edit(nat_edit_args(99)), &store, &fake)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("not found") && e.contains("patronus firewall nat list"),
            "{e}"
        );
    }

    #[tokio::test]
    async fn rule_hits_reads_the_stored_counters_of_the_web_page() {
        use patronus_firewall::hits::{Count, Tag};
        let store = ConfigStore::open_in_memory().await.unwrap();
        let fake = Fake::default();
        rule_on(RuleCommands::Add(add("a", "80")), &store, &fake)
            .await
            .unwrap();
        let id = ids(&store, &fake).await[0].0;
        let mut totals = std::collections::BTreeMap::new();
        totals.insert(
            Tag::Rule(u64::from(id)),
            Count {
                packets: 7,
                bytes: 700,
            },
        );
        hit_store::record(&store, &totals, 1_000).await.unwrap();
        let all = hit_store::read(&store).await.unwrap();
        assert_eq!(
            hit_store::for_rule(&all, u64::from(id), false).map(|h| h.packets),
            Some(7)
        );
        // both formats run on the stored numbers; an empty store says what to do
        for o in [OUTPUT_TABLE, OUTPUT_JSON] {
            rule_on(RuleCommands::Hits { output: o.into() }, &store, &fake)
                .await
                .unwrap();
        }
        hit_store::reset(&store).await.unwrap();
        assert!(hit_store::read(&store).await.unwrap().is_empty());
        rule_on(
            RuleCommands::Hits {
                output: OUTPUT_TABLE.into(),
            },
            &store,
            &fake,
        )
        .await
        .unwrap();
    }
}
