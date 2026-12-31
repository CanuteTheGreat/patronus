//! `patronus dns`: names from the command line. The same code path as the web page "DNS & filtering"
//! and `/api/dns*`, `/api/dns-filter*`, `/api/dns-policy*` (`patronus_network::lan_ops::LanOps`): every
//! change is validated, saved, applied and undone when the apply fails. Validation, defaults and allowed
//! values live in `patronus_network::{dns, dnsfilter}`.

use super::lanops::{json_or, mapped, ops, settings_report, show, unknown_id};
use crate::areas::dns::{
    BlockCommands, DnsCommands, DomainCommands, FilterAllowCommands, FilterCommands,
    FilterListCommands, FilterLogCommands, HostCommands, ListArgs, SetArgs,
};
use crate::outln;
use patronus_network::lan_ops::LanOps;
use patronus_network::{dns, dnsfilter};
use serde_json::json;
use std::path::PathBuf;

pub async fn run(action: DnsCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let ops = ops(db.as_deref()).await?;
    print!("{}", exec(&ops, action).await?);
    Ok(())
}

/// The work of the command, as the text it prints (tests run it on a store without daemons).
pub(crate) async fn exec(ops: &LanOps, action: DnsCommands) -> anyhow::Result<String> {
    let text = match action {
        DnsCommands::Show { output } => show_all(ops, &output).await?,
        DnsCommands::Set(a) => set(ops, a).await?,
        DnsCommands::Host { action } => match action {
            HostCommands::Add {
                hostname,
                domain,
                address,
                description,
            } => {
                let id = ops
                    .add_host(dns::HostInput {
                        hostname: hostname.clone(),
                        domain: domain.clone(),
                        address: address.clone(),
                        description,
                    })
                    .await?;
                format!("added: {hostname}.{domain} now answers {address} (id {id})\n")
            }
            HostCommands::Delete { id } => delete(ops, "hosts", id).await?,
        },
        DnsCommands::Domain { action } => match action {
            DomainCommands::Add {
                domain,
                server,
                description,
            } => {
                let id = ops
                    .add_domain(dns::DomainInput {
                        domain: domain.clone(),
                        server: server.clone(),
                        description,
                    })
                    .await?;
                format!("added: questions for {domain} now go to {server} (id {id})\n")
            }
            DomainCommands::Delete { id } => delete(ops, "domains", id).await?,
        },
        DnsCommands::Block { action } => match action {
            BlockCommands::Add {
                domain,
                description,
            } => {
                let id = ops
                    .add_blocked(dns::BlockInput {
                        domain: domain.clone(),
                        description,
                    })
                    .await?;
                format!("added: {domain} is never answered now (id {id})\n")
            }
            BlockCommands::Delete { id } => delete(ops, "blocklist", id).await?,
        },
        DnsCommands::Filter { action } => filter(ops, action).await?,
        #[cfg(feature = "segmentation")]
        DnsCommands::Policy { action } => policy(ops, action).await?,
    };
    Ok(text)
}

async fn delete(ops: &LanOps, table: &str, id: i64) -> anyhow::Result<String> {
    ops.delete_dns(table, id)
        .await
        .map_err(|e| unknown_id(e, "entry", "dns show"))?;
    Ok(format!("deleted: entry {id}\n"))
}

async fn show_all(ops: &LanOps, output: &str) -> anyhow::Result<String> {
    let v = ops.dns_overview().await?;
    json_or(output, &v, || {
        let s = &v["settings"];
        let mut out = String::new();
        outln!(
            out,
            "mode {}  upstreams {}  dnssec {}  block mode {}  local domain {}",
            show(&s["mode"]),
            show(&s["upstreams"]),
            show(&s["dnssec"]),
            show(&s["block_mode"]),
            show(&s["local_domain"])
        );
        for h in v["hosts"].as_array().into_iter().flatten() {
            outln!(
                out,
                "host    {:<4} {}.{} -> {}  {}",
                show(&h["id"]),
                show(&h["hostname"]),
                show(&h["domain"]),
                show(&h["address"]),
                show(&h["description"])
            );
        }
        for d in v["domains"].as_array().into_iter().flatten() {
            outln!(
                out,
                "domain  {:<4} {} -> {}@{}  {}",
                show(&d["id"]),
                show(&d["domain"]),
                show(&d["server"]),
                show(&d["port"]),
                show(&d["description"])
            );
        }
        for b in v["blocklist"].as_array().into_iter().flatten() {
            outln!(
                out,
                "blocked {:<4} {}  {}",
                show(&b["id"]),
                show(&b["domain"]),
                show(&b["description"])
            );
        }
        out
    })
}

async fn set(ops: &LanOps, a: SetArgs) -> anyhow::Result<String> {
    let before = serde_json::to_value(dns::settings(ops.store()).await.map_err(mapped)?)?;
    ops.save_dns_settings(dns::DnsSettingsInput {
        local_domain: a.local_domain,
        cache_size: a.cache_size,
        log_queries: a.log_queries,
        mode: a.mode,
        upstreams: a.upstreams,
        dnssec: a.dnssec,
        interfaces: a.interfaces,
        blocklist_urls: a.blocklist_urls,
        block_mode: a.block_mode,
        rebind_protection: a.rebind_protection,
        rebind_exceptions: a.rebind_exceptions,
        upstream_tls: a.upstream_tls,
        upstream_tls_name: a.upstream_tls_name,
    })
    .await?;
    let after = serde_json::to_value(dns::settings(ops.store()).await.map_err(mapped)?)?;
    Ok(settings_report("DNS settings", &before, &after))
}

fn list_input(catalog: Option<String>, a: ListArgs) -> anyhow::Result<dnsfilter::ListInput> {
    let auth_key = match a.key_file {
        Some(f) => Some(super::secret::read_secret("access key", Some(&f), false)?),
        None => None,
    };
    Ok(dnsfilter::ListInput {
        catalog,
        name: a.name,
        url: a.url,
        format: a.format,
        subdomains: a.subdomains,
        enabled: a.enabled,
        action: a.action,
        auth_key,
    })
}

async fn filter(ops: &LanOps, action: FilterCommands) -> anyhow::Result<String> {
    Ok(match action {
        FilterCommands::Show { output } => {
            let v = ops.dns_filter_overview().await?;
            json_or(&output, &v, || {
                let mut out = String::new();
                outln!(
                    out,
                    "mode {}  names loaded {}",
                    show(&v["mode"]),
                    show(&v["used"])
                );
                for l in v["lists"].as_array().into_iter().flatten() {
                    outln!(
                        out,
                        "list  {:<4} {:<24} {:<8} {:<8} blocked today {}",
                        show(&l["id"]),
                        show(&l["name"]),
                        show(&l["format"]),
                        if l["enabled"] == json!(true) {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        show(&l["blocked_today"])
                    );
                }
                for a in v["allow"].as_array().into_iter().flatten() {
                    outln!(
                        out,
                        "allow {:<4} {:<9} {}",
                        show(&a["id"]),
                        show(&a["kind"]),
                        show(&a["pattern"])
                    );
                }
                out
            })?
        }
        FilterCommands::List { action } => match action {
            FilterListCommands::Add { catalog, args } => {
                let label = catalog.clone().or(args.name.clone()).unwrap_or_default();
                let id = ops.dns_filter_add_list(list_input(catalog, args)?).await?;
                format!("added: block list {label} (id {id}); it is downloaded now\n")
            }
            FilterListCommands::Set { id, args } => {
                ops.dns_filter_update_list(id, list_input(None, args)?)
                    .await
                    .map_err(|e| unknown_id(e, "list", "dns filter show"))?;
                format!("changed: block list {id}\n")
            }
            FilterListCommands::Delete { id } => {
                ops.dns_filter_delete_list(id)
                    .await
                    .map_err(|e| unknown_id(e, "list", "dns filter show"))?;
                format!("deleted: block list {id}\n")
            }
        },
        FilterCommands::Allow { action } => match action {
            FilterAllowCommands::Add {
                kind,
                pattern,
                description,
            } => {
                let id = ops
                    .dns_filter_add_allow(dnsfilter::AllowInput {
                        kind: kind.clone(),
                        pattern: pattern.clone(),
                        description,
                    })
                    .await?;
                format!("added: {pattern} ({kind}) is never blocked (id {id})\n")
            }
            FilterAllowCommands::Delete { id } => {
                ops.dns_filter_delete_allow(id)
                    .await
                    .map_err(|e| unknown_id(e, "allow entry", "dns filter show"))?;
                format!("deleted: allow entry {id}\n")
            }
        },
        FilterCommands::Refresh { id } => {
            let r = ops
                .dns_filter_refresh(id)
                .await
                .map_err(|e| unknown_id(e, "block list", "dns filter show"))?;
            let mut out = String::from(
                "refresh asked for: the block lists are downloaded now and the DNS server re-applied\n",
            );
            for l in r {
                outln!(out, "  {l}");
            }
            out
        }
        FilterCommands::Settings {
            refresh_hours,
            max_domains,
        } => {
            let before = dnsfilter::filter_settings(ops.store())
                .await
                .map_err(mapped)?;
            ops.dns_filter_save_settings(dnsfilter::FilterSettingsInput {
                refresh_hours,
                max_domains,
            })
            .await?;
            let after = dnsfilter::filter_settings(ops.store())
                .await
                .map_err(mapped)?;
            settings_report(
                "block list settings",
                &serde_json::to_value(before)?,
                &serde_json::to_value(after)?,
            )
        }
        FilterCommands::Log { action } => {
            match action {
                FilterLogCommands::Show {
                    search,
                    blocked,
                    client,
                    limit,
                    output,
                } => {
                    let rows = dnsfilter::search_log(
                        ops.store(),
                        &dnsfilter::LogQuery {
                            q: search,
                            blocked,
                            client,
                            limit,
                        },
                    )
                    .await
                    .map_err(mapped)?;
                    let v = json!({ "rows": rows });
                    json_or(&output, &v, || {
                        let mut out = String::new();
                        if rows.is_empty() {
                            outln!(out, "no questions recorded (turn on `patronus dns set --log-queries true`)");
                        }
                        for r in &rows {
                            outln!(
                                out,
                                "{} {:<16} {:<6} {:<8} {} {}",
                                show(&r["ts"]),
                                show(&r["client"]),
                                show(&r["qtype"]),
                                show(&r["rcode"]),
                                show(&r["qname"]),
                                show(&r["blocked_by"])
                            );
                        }
                        out
                    })?
                }
                FilterLogCommands::Clear => {
                    let n = dnsfilter::clear_log(ops.store()).await.map_err(mapped)?;
                    if n == 0 {
                        "the question log was already empty\n".to_string()
                    } else {
                        format!("deleted: {n} recorded questions\n")
                    }
                }
            }
        }
    })
}

#[cfg(feature = "segmentation")]
async fn policy(ops: &LanOps, action: crate::areas::dns::PolicyCommands) -> anyhow::Result<String> {
    use crate::areas::dns::PolicyCommands as P;
    Ok(match action {
        P::Show { output } => {
            let v = ops.dnspol_overview().await?;
            json_or(&output, &v, || {
                let mut out = String::new();
                for p in v["policies"].as_array().into_iter().flatten() {
                    outln!(
                        out,
                        "{:<4} {:<24} {}{}",
                        show(&p["id"]),
                        show(&p["name"]),
                        show(&p["effective_lists"]),
                        if p["is_default"] == json!(true) {
                            "  (default)"
                        } else {
                            ""
                        }
                    );
                }
                out
            })?
        }
        P::Test {
            name,
            device,
            ip,
            policy,
            qtype,
            output,
        } => {
            let ip = match ip.as_deref().filter(|v| !v.is_empty()) {
                Some(v) => Some(v.parse().map_err(|_| {
                    anyhow::anyhow!("{v:?} is not an address; give one like 192.168.1.50")
                })?),
                None => None,
            };
            let t = patronus_network::dnspolicy::Target { device, ip, policy };
            let v = ops.dnspol_test(t, &name, &qtype).await?;
            json_or(&output, &v, || {
                serde_json::to_string_pretty(&v).unwrap_or_default() + "\n"
            })?
        }
        P::Default { policy_id } => {
            let before = patronus_network::seg_dns::default_policy(ops.store())
                .await
                .map_err(mapped)?;
            if before.id == policy_id {
                format!("policy {policy_id} is already the default: nothing changed\n")
            } else {
                ops.dnspol_set_default(policy_id)
                    .await
                    .map_err(|e| unknown_id(e, "policy", "dns policy show"))?;
                format!("changed: default policy {} -> {policy_id}\n", before.id)
            }
        }
    })
}
