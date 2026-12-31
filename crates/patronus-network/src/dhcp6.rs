//! DHCPv6 server pools (stateful addresses): store model + config fragments
//! for Kea (`/etc/kea/kea-dhcp6.conf`) and dnsmasq. Applied by
//! [`crate::dhcp::DhcpApplier`] together with DHCPv4 and router
//! advertisements ([`crate::ra`]), because dnsmasq serves all three from one
//! config and DHCPv6 clients only ask once an RA tells them to (M flag).

use crate::lan::{self, db_err, invalid, now, IfAddr};
use patronus_config::store::ConfigStore;
use patronus_config::ApplyReport;
use patronus_core::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::net::{IpAddr, Ipv6Addr};

pub const KEA6_CONF: &str = "/etc/kea/kea-dhcp6.conf";
pub const KEA6_BIN: &str = "/usr/sbin/kea-dhcp6";
pub const KEA6_LEASES: &str = "/var/lib/kea/kea-leases6.csv";

/// Prefix length of a new DHCPv6 pool (the page form, the API and `patronus dhcp v6 add` start from this).
pub const DEFAULT_PREFIX_LEN: u8 = 64;
/// Shortest and longest prefix length of a DHCPv6 pool.
pub const MIN_PREFIX_LEN: u8 = 48;
pub const MAX_PREFIX_LEN: u8 = 128;

/// A DHCPv6 pool as stored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Dhcp6Pool {
    pub id: i64,
    pub interface: String,
    pub enabled: bool,
    pub range_start: Ipv6Addr,
    pub range_end: Ipv6Addr,
    pub prefix_len: u8,
    pub lease_time: u32,
    pub dns_servers: Vec<IpAddr>,
    pub description: Option<String>,
}

impl Dhcp6Pool {
    /// A range like `::1000`-`::ffff` (no prefix bits set): the pool follows
    /// whatever prefixes the interface carries, a delegated (dynamic) one
    /// and any static ULA alike. Only dnsmasq (`constructor:`) can do this.
    pub fn is_prefix_relative(&self) -> bool {
        is_relative(self.range_start, self.range_end, self.prefix_len)
    }
}

/// Both addresses lie wholly in the host part (prefix bits all zero).
pub fn is_relative(start: Ipv6Addr, end: Ipv6Addr, prefix_len: u8) -> bool {
    let mask = u128::MAX
        .checked_shl(128 - prefix_len.min(128) as u32)
        .unwrap_or(0);
    u128::from(start) & mask == 0 && u128::from(end) & mask == 0
}

/// API/UI input (strings, validated by [`Dhcp6Input::validate`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dhcp6Input {
    pub interface: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub range_start: String,
    pub range_end: String,
    #[serde(default)]
    pub prefix_len: Option<u8>,
    #[serde(default)]
    pub lease_time: Option<u32>,
    #[serde(default)]
    pub dns_servers: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

fn yes() -> bool {
    true
}

impl Dhcp6Input {
    pub fn validate(&self) -> Result<Dhcp6Pool> {
        let interface = lan::check_iface_spec(&self.interface)?;
        let p = |what: &str, s: &str| -> Result<Ipv6Addr> {
            s.trim()
                .parse()
                .map_err(|_| invalid(format!("{what} {s:?} (an IPv6 address)")))
        };
        let range_start = p("range start", &self.range_start)?;
        let range_end = p("range end", &self.range_end)?;
        if u128::from(range_start) > u128::from(range_end) {
            return Err(invalid("range: start is after end"));
        }
        let prefix_len = self.prefix_len.unwrap_or(DEFAULT_PREFIX_LEN);
        if !(MIN_PREFIX_LEN..=MAX_PREFIX_LEN).contains(&prefix_len) {
            return Err(invalid(format!(
                "prefix length ({MIN_PREFIX_LEN}-{MAX_PREFIX_LEN})"
            )));
        }
        let mask = u128::MAX << (128 - prefix_len as u32);
        if u128::from(range_start) & mask != u128::from(range_end) & mask {
            return Err(invalid("range: start and end are not in the same prefix"));
        }
        let lease_time = self.lease_time.unwrap_or(crate::dhcp::DEFAULT_LEASE_TIME);
        if !(crate::dhcp::MIN_LEASE_TIME..=crate::dhcp::MAX_LEASE_TIME).contains(&lease_time) {
            return Err(invalid("lease time (120 s to 1 year)"));
        }
        Ok(Dhcp6Pool {
            id: 0,
            interface,
            enabled: self.enabled,
            range_start,
            range_end,
            prefix_len,
            lease_time,
            dns_servers: lan::parse_ip_list(
                "DNS server",
                self.dns_servers.as_deref().unwrap_or(""),
            )?,
            description: lan::check_description(self.description.as_deref())?,
        })
    }
}

impl Dhcp6Pool {
    /// The input that would save exactly this pool (the edit commands change single fields of it).
    pub fn to_input(&self) -> Dhcp6Input {
        Dhcp6Input {
            interface: self.interface.clone(),
            enabled: self.enabled,
            range_start: self.range_start.to_string(),
            range_end: self.range_end.to_string(),
            prefix_len: Some(self.prefix_len),
            lease_time: Some(self.lease_time),
            dns_servers: lan::join_ips(&self.dns_servers),
            description: self.description.clone(),
        }
    }
}

fn row_to_pool(r: &sqlx::sqlite::SqliteRow) -> Option<Dhcp6Pool> {
    Some(Dhcp6Pool {
        id: r.get("id"),
        interface: r.get("interface"),
        enabled: r.get::<i64, _>("enabled") != 0,
        range_start: r.get::<String, _>("range_start").parse().ok()?,
        range_end: r.get::<String, _>("range_end").parse().ok()?,
        prefix_len: r.get::<i64, _>("prefix_len") as u8,
        lease_time: r.get::<i64, _>("lease_time") as u32,
        dns_servers: lan::parse_ip_list(
            "",
            &r.get::<Option<String>, _>("dns_servers")
                .unwrap_or_default(),
        )
        .unwrap_or_default(),
        description: r.get("description"),
    })
}

pub async fn list(store: &ConfigStore) -> Result<Vec<Dhcp6Pool>> {
    let rows = sqlx::query("SELECT * FROM dhcp6_pools ORDER BY id")
        .fetch_all(store.pool()?)
        .await
        .map_err(db_err("load DHCPv6 pools"))?;
    Ok(rows.iter().filter_map(row_to_pool).collect())
}

pub async fn upsert(store: &ConfigStore, id: Option<i64>, p: &Dhcp6Pool) -> Result<i64> {
    let dns = lan::join_ips(&p.dns_servers);
    let mut q = match id {
        None => sqlx::query(
            "INSERT INTO dhcp6_pools (interface, enabled, range_start, range_end, prefix_len,
             lease_time, dns_servers, description, updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
        ),
        Some(_) => sqlx::query(
            "UPDATE dhcp6_pools SET interface=?, enabled=?, range_start=?, range_end=?,
             prefix_len=?, lease_time=?, dns_servers=?, description=?, updated_at=? WHERE id=?",
        ),
    }
    .bind(&p.interface)
    .bind(p.enabled as i64)
    .bind(p.range_start.to_string())
    .bind(p.range_end.to_string())
    .bind(p.prefix_len as i64)
    .bind(p.lease_time as i64)
    .bind(dns)
    .bind(&p.description)
    .bind(now());
    if let Some(i) = id {
        q = q.bind(i);
    }
    let res = q
        .execute(store.pool()?)
        .await
        .map_err(|e| lan::unique_err(e, &p.interface))?;
    match id {
        Some(i) if res.rows_affected() == 0 => Err(patronus_core::Error::Config(format!(
            "DHCPv6 pool {i} not found"
        ))),
        Some(i) => Ok(i),
        None => Ok(res.last_insert_rowid()),
    }
}

pub async fn delete(store: &ConfigStore, id: i64) -> Result<()> {
    let r = sqlx::query("DELETE FROM dhcp6_pools WHERE id = ?")
        .bind(id)
        .execute(store.pool()?)
        .await
        .map_err(db_err("delete DHCPv6 pool"))?;
    if r.rows_affected() == 0 {
        return Err(patronus_core::Error::Config(format!(
            "DHCPv6 pool {id} not found"
        )));
    }
    Ok(())
}

/// A pool bound to a device and the router's address in its prefix.
#[derive(Debug, Clone)]
pub struct Resolved6 {
    pub pool: Dhcp6Pool,
    pub dev: String,
    pub router: Ipv6Addr,
    pub subnet: String,
}

/// Bind enabled pools to devices (the device whose global address prefix
/// holds the range); warn and skip the rest.
pub async fn resolve(
    store: &ConfigStore,
    addrs: &[IfAddr],
    rep: &mut ApplyReport,
) -> Result<Vec<Resolved6>> {
    let mut out = Vec::new();
    for p in list(store).await?.into_iter().filter(|p| p.enabled) {
        let devs = lan::resolve_iface(store, &p.interface).await?;
        if devs.is_empty() {
            rep.warn(format!(
                "DHCPv6 pool on {}: interface role is not assigned, skipped",
                p.interface
            ));
            continue;
        }
        let relative = p.is_prefix_relative();
        let hit = addrs.iter().find(|a| {
            devs.contains(&a.ifname)
                && a.is_global_v6()
                && a.prefix == p.prefix_len
                && (relative
                    || a.network()
                        .is_some_and(|n| n.contains(IpAddr::V6(p.range_start))))
        });
        match hit {
            Some(a) => {
                let IpAddr::V6(router) = a.addr else { continue };
                out.push(Resolved6 {
                    subnet: a.network().map(|n| n.to_string()).unwrap_or_default(),
                    dev: a.ifname.clone(),
                    router,
                    pool: p,
                });
            }
            None if relative => rep.warn(format!(
                "DHCPv6 pool {}-{} on {}: no global /{} address on {} yet (waiting for a \
                 delegated prefix or a static address), skipped",
                p.range_start,
                p.range_end,
                p.interface,
                p.prefix_len,
                devs.join(",")
            )),
            None => rep.warn(format!(
                "DHCPv6 pool {}-{} on {}: no address in that /{} on {}, skipped",
                p.range_start,
                p.range_end,
                p.interface,
                p.prefix_len,
                devs.join(",")
            )),
        }
    }
    Ok(out)
}

fn dns_for(r: &Resolved6, dns_on: bool) -> Vec<String> {
    if !r.pool.dns_servers.is_empty() {
        r.pool
            .dns_servers
            .iter()
            .filter(|a| a.is_ipv6())
            .map(|a| a.to_string())
            .collect()
    } else if dns_on {
        vec![r.router.to_string()]
    } else {
        vec![]
    }
}

/// `/etc/kea/kea-dhcp6.conf` for the resolved pools.
pub fn render_kea(pools: &[Resolved6], dns_on: bool) -> String {
    render_kea_ddns(pools, dns_on, None)
}

/// [`render_kea`] plus the `dhcp-ddns` block when Kea DDNS is on.
pub fn render_kea_ddns(
    pools: &[Resolved6],
    dns_on: bool,
    ddns: Option<&crate::dhcp::DdnsSide>,
) -> String {
    let mut ifaces: Vec<&str> = pools.iter().map(|r| r.dev.as_str()).collect();
    ifaces.sort();
    ifaces.dedup();
    let subnets: Vec<Value> = pools
        .iter()
        .map(|r| {
            let dns = dns_for(r, dns_on);
            let mut s = json!({
                "id": r.pool.id,
                "subnet": r.subnet,
                "interface": r.dev,
                "pools": [{"pool": format!("{} - {}", r.pool.range_start, r.pool.range_end)}],
                "valid-lifetime": r.pool.lease_time,
                "preferred-lifetime": r.pool.lease_time / 2 + r.pool.lease_time / 4,
            });
            if !dns.is_empty() {
                s["option-data"] = json!([{"name": "dns-servers", "data": dns.join(", ")}]);
            }
            s
        })
        .collect();
    #[allow(unused_mut)]
    let mut doc = json!({
        "Dhcp6": {
            "interfaces-config": {"interfaces": ifaces},
            "lease-database": {"type": "memfile", "persist": true, "name": KEA6_LEASES, "lfc-interval": 3600},
            "subnet6": subnets,
            "loggers": [{"name": "kea-dhcp6", "severity": "INFO"}],
        }
    });
    #[cfg(feature = "kea-ddns")]
    if let Some(d) = ddns {
        for (k, v) in crate::keaddns::kea_block(d) {
            doc["Dhcp6"][k] = v;
        }
    }
    #[cfg(not(feature = "kea-ddns"))]
    let _ = ddns;
    format!(
        "{}{}\n",
        lan::header("//", "Kea DHCPv6 server"),
        serde_json::to_string_pretty(&doc).unwrap_or_default()
    )
}

/// dnsmasq lines for one pool (the RA mode decides `slaac`).
pub fn dnsmasq_lines(r: &Resolved6, with_slaac: bool, dns_on: bool) -> Vec<String> {
    let tag = format!("v6p{}", r.pool.id);
    // prefix-relative: dnsmasq builds one range per prefix on the device
    // (delegated + ULA), re-evaluated as the prefix changes
    let ctor = if r.pool.is_prefix_relative() {
        format!("constructor:{},", r.dev)
    } else {
        String::new()
    };
    let mut v = vec![format!(
        "dhcp-range=set:{tag},{},{},{ctor}{}{},{}",
        r.pool.range_start,
        r.pool.range_end,
        if with_slaac { "slaac," } else { "" },
        r.pool.prefix_len,
        r.pool.lease_time
    )];
    let dns = dns_for(r, dns_on);
    if !dns.is_empty() {
        v.push(format!(
            "dhcp-option=tag:{tag},option6:dns-server,{}",
            dns.iter()
                .map(|a| format!("[{a}]"))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    v
}

/// dnsmasq lines for a prefix-relative pool on a LAN whose prefix follows the active uplink:
/// SLAAC on every prefix of the device and DHCPv6 for options (DNS) only, no leased addresses.
pub fn dnsmasq_stateless_lines(r: &Resolved6, dns_on: bool) -> Vec<String> {
    let tag = format!("v6p{}", r.pool.id);
    let mut v = vec![format!(
        "dhcp-range=set:{tag},::,constructor:{},ra-stateless,64",
        r.dev
    )];
    let dns = dns_for(r, dns_on);
    if !dns.is_empty() {
        v.push(format!(
            "dhcp-option=tag:{tag},option6:dns-server,{}",
            dns.iter()
                .map(|a| format!("[{a}]"))
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ranges() {
        let mut i = Dhcp6Input {
            interface: "@lan".into(),
            enabled: true,
            range_start: "fd00:50::100".into(),
            range_end: "fd00:50::1ff".into(),
            ..Default::default()
        };
        assert!(i.validate().is_ok());
        i.range_end = "fd00:51::1".into();
        assert!(i.validate().unwrap_err().to_string().contains("Invalid"));
        i.range_end = "nope".into();
        assert!(i.validate().is_err());
    }

    #[test]
    fn prefix_relative_ranges() {
        let mk = |a: &str, b: &str| Dhcp6Input {
            interface: "@lan".into(),
            range_start: a.into(),
            range_end: b.into(),
            ..Default::default()
        };
        let rel = mk("::1000", "::ffff").validate().unwrap();
        assert!(rel.is_prefix_relative());
        assert!(!mk("fd00:50::100", "fd00:50::1ff")
            .validate()
            .unwrap()
            .is_prefix_relative());
        assert!(!mk("2001:db8::100", "2001:db8::1ff")
            .validate()
            .unwrap()
            .is_prefix_relative());
        // /48 pools: a range using bits inside the prefix is not relative
        assert!(is_relative(
            "::1:0:0:1".parse().unwrap(),
            "::1:0:0:2".parse().unwrap(),
            64
        ));
        assert!(!is_relative(
            "0:0:0:1::1".parse().unwrap(),
            "0:0:0:1::2".parse().unwrap(),
            64
        ));
    }

    #[test]
    fn a_followed_lan_leases_no_addresses() {
        // kingscross 2026-11-30: a DHCPv6 /128 from the cable prefix stayed preferred through a
        // Starlink failover (T1 = 12 h), so the host kept sourcing from the dead line
        let r = Resolved6 {
            pool: mk_pool("::1000", "::ffff"),
            dev: "ens18".into(),
            router: "fda7:54c1:2161::1".parse().unwrap(),
            subnet: "fda7:54c1:2161::/64".into(),
        };
        let v = dnsmasq_stateless_lines(&r, false);
        assert_eq!(
            v,
            ["dhcp-range=set:v6p1,::,constructor:ens18,ra-stateless,64"]
        );
        let v = dnsmasq_stateless_lines(&r, true);
        assert_eq!(v.len(), 2, "DNS still comes by DHCPv6: {v:?}");
        assert!(
            v[1].starts_with("dhcp-option=tag:v6p1,option6:dns-server,["),
            "{v:?}"
        );
    }

    #[test]
    fn relative_pool_renders_constructor() {
        let pool = mk_pool("::1000", "::ffff");
        let r = Resolved6 {
            pool,
            dev: "br-lan".into(),
            router: "fd00:50::1".parse().unwrap(),
            subnet: "fd00:50::/64".into(),
        };
        let v = dnsmasq_lines(&r, false, false);
        assert_eq!(
            v[0],
            "dhcp-range=set:v6p1,::1000,::ffff,constructor:br-lan,64,3600"
        );
        let v = dnsmasq_lines(&r, true, false);
        assert_eq!(
            v[0],
            "dhcp-range=set:v6p1,::1000,::ffff,constructor:br-lan,slaac,64,3600"
        );
        // an absolute pool is unchanged
        let abs = Resolved6 {
            pool: mk_pool("fd00:50::100", "fd00:50::1ff"),
            ..r
        };
        assert_eq!(
            dnsmasq_lines(&abs, false, false)[0],
            "dhcp-range=set:v6p1,fd00:50::100,fd00:50::1ff,64,3600"
        );
    }

    fn mk_pool(a: &str, b: &str) -> Dhcp6Pool {
        Dhcp6Pool {
            id: 1,
            interface: "@lan".into(),
            enabled: true,
            range_start: a.parse().unwrap(),
            range_end: b.parse().unwrap(),
            prefix_len: 64,
            lease_time: 3600,
            dns_servers: vec![],
            description: None,
        }
    }
}
