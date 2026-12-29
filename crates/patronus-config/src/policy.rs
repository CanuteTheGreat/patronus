//! Policy routing contract between the firewall (lane B) and routing
//! (lane E). A firewall rule's `gateway` names a gateway or gateway group;
//! the firewall marks the packets the rule matches with that name's mark
//! (`meta mark set`), and the routes phase keeps one routing table per
//! gateway / group, numbered like the mark, reached through an
//! `ip rule fwmark <mark> lookup <mark>`.

use crate::store::ConfigStore;
use patronus_core::{Error, Result};
use sqlx::Row;
use std::collections::BTreeMap;

/// Marks / table numbers of gateways: base + `route_gateways.id`.
pub const GATEWAY_MARK_BASE: u32 = 0x1_0000;
/// Marks / table numbers of gateway groups: base + `route_gateway_groups.id`.
pub const GROUP_MARK_BASE: u32 = 0x2_0000;

fn mark(base: u32, id: i64) -> Option<u32> {
    (1..0x1_0000).contains(&id).then(|| base + id as u32)
}

/// The mark (and routing table) of gateway row `id`.
pub fn gateway_mark(id: i64) -> Option<u32> {
    mark(GATEWAY_MARK_BASE, id)
}

/// The mark (and routing table) of gateway group row `id`.
pub fn group_mark(id: i64) -> Option<u32> {
    mark(GROUP_MARK_BASE, id)
}

/// Every gateway and group name with its mark.
pub async fn policy_marks(store: &ConfigStore) -> Result<BTreeMap<String, u32>> {
    let mut out = BTreeMap::new();
    for (table, f) in [
        ("route_gateways", gateway_mark as fn(i64) -> Option<u32>),
        ("route_gateway_groups", group_mark),
    ] {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT id, name FROM {table}")))
            .fetch_all(store.pool()?)
            .await
            .map_err(|e| Error::Config(format!("read {table}: {e}")))?;
        for r in rows {
            if let Some(m) = f(r.get::<i64, _>(0)) {
                out.insert(r.get::<String, _>(1), m);
            }
        }
    }
    Ok(out)
}

/// Reply routing (pfSense "reply-to"): packets of a connection that came in on an uplink carry
/// that uplink's number in the top byte of their packet mark (`0xNN000000`, mask
/// [`REPLY_MARK_MASK`]; the policy marks above only use bits 0-17, so the two never clash). The
/// firewall stores it in the conntrack mark when the first packet arrives and restores it on the
/// reply direction; the routes phase keeps one table per uplink, numbered like the mark, reached
/// through `ip rule fwmark 0xNN000000/0xff000000`.
pub const REPLY_MARK_MASK: u32 = 0xff00_0000;
/// Bit position of the uplink number inside the mark.
pub const REPLY_MARK_SHIFT: u32 = 24;
/// Smallest table number of a reply table (also the mark of uplink 1).
pub const REPLY_TABLE_BASE: u32 = 1 << REPLY_MARK_SHIFT;

/// Whether a routing table number belongs to reply routing.
pub fn is_reply_table(t: u32) -> bool {
    t >= REPLY_TABLE_BASE && t & !REPLY_MARK_MASK == 0
}

/// An uplink with reply routing on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ReplyWan {
    /// Device name.
    pub dev: String,
    /// Role (`wan`, `opt1`...).
    pub role: String,
    /// Packet/conntrack mark and routing table of this uplink.
    pub mark: u32,
    /// Static upstream gateways of the interface (None = learned from the kernel).
    pub gateway4: Option<String>,
    pub gateway6: Option<String>,
}

/// Interfaces with reply routing: enabled, not switched off (`interfaces.reply_to`), role other
/// than `lan`/`mgmt`, and either the WAN role, an upstream gateway of their own, a DHCP client or
/// a gateway row of the Routing page; and only while there are at least two such uplinks. The mark is the row id of the interface (1..=255), so it
/// stays the same while other interfaces come and go.
pub async fn reply_wans(store: &ConfigStore) -> Result<Vec<ReplyWan>> {
    let rows = sqlx::query(
        "SELECT i.rowid, i.name, i.role, i.gateway4, i.gateway6,
                (SELECT count(*) FROM route_gateways g
                   WHERE g.interface = i.name OR lower(g.interface) = '@' || lower(i.role)) AS gws,
                i.ipv4_mode
           FROM interfaces i
          WHERE i.enabled = 1 AND i.reply_to != 0 AND i.role IS NOT NULL
          ORDER BY i.rowid",
    )
    .fetch_all(store.pool()?)
    .await
    .map_err(|e| Error::Config(format!("read uplinks: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        let (id, dev, role): (i64, String, String) = (r.get(0), r.get(1), r.get(2));
        let role_l = role.to_ascii_lowercase();
        if role_l == "lan" || role_l == "mgmt" || !(1..=255).contains(&id) {
            continue;
        }
        let nz = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
        let (g4, g6): (Option<String>, Option<String>) = (nz(r.get(3)), nz(r.get(4)));
        let gws: i64 = r.get(5);
        let mode: String = r.get(6);
        if role_l != "wan" && g4.is_none() && g6.is_none() && gws == 0 && mode != "dhcp" {
            continue;
        }
        out.push(ReplyWan {
            dev,
            role: role_l,
            mark: (id as u32) << REPLY_MARK_SHIFT,
            gateway4: g4,
            gateway6: g6,
        });
    }
    // with one uplink every reply already leaves by it: nothing to render
    if out.len() < 2 {
        out.clear();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gateways_and_groups_get_distinct_marks() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        for n in ["A", "B"] {
            sqlx::query(
                "INSERT INTO route_gateways (name, interface, updated_at) VALUES (?, '@wan', 0)",
            )
            .bind(n)
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        }
        sqlx::query("INSERT INTO route_gateway_groups (name, updated_at) VALUES ('G', 0)")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        let m = policy_marks(&s).await.unwrap();
        assert_eq!(m["A"], 0x1_0001);
        assert_eq!(m["B"], 0x1_0002);
        assert_eq!(m["G"], 0x2_0001);
        assert_eq!(gateway_mark(0), None);
        assert_eq!(gateway_mark(0xffff), Some(0x1_ffff));
        assert_eq!(
            gateway_mark(0x1_0000),
            None,
            "would collide with the group range"
        );
        assert_eq!(group_mark(-1), None);
    }

    async fn iface(s: &ConfigStore, name: &str, role: &str, gw4: Option<&str>, mode: &str) {
        sqlx::query(
            "INSERT INTO interfaces (name, role, gateway4, ipv4_mode, updated_at) VALUES (?, ?, ?, ?, 0)",
        )
        .bind(name)
        .bind(role)
        .bind(gw4)
        .bind(mode)
        .execute(s.pool().unwrap())
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn reply_routing_needs_two_uplinks_and_each_can_be_switched_off() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        iface(&s, "eth0", "wan", None, "dhcp").await;
        iface(&s, "eth1", "lan", None, "static").await;
        assert!(reply_wans(&s).await.unwrap().is_empty(), "one uplink");
        // an OPT interface with no gateway / DHCP is not an uplink
        iface(&s, "eth2", "opt1", None, "static").await;
        assert!(reply_wans(&s).await.unwrap().is_empty());
        // ... with a gateway it is
        sqlx::query("UPDATE interfaces SET gateway4 = '100.64.0.1' WHERE name = 'eth2'")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        let w = reply_wans(&s).await.unwrap();
        assert_eq!(
            w.iter().map(|x| x.dev.as_str()).collect::<Vec<_>>(),
            ["eth0", "eth2"]
        );
        assert_ne!(w[0].mark, w[1].mark);
        for x in &w {
            assert_eq!(
                x.mark & !REPLY_MARK_MASK,
                0,
                "marks live in the top byte only"
            );
            assert!(is_reply_table(x.mark));
        }
        assert_eq!(w[1].gateway4.as_deref(), Some("100.64.0.1"));
        // a gateway row of the Routing page also makes an uplink
        iface(&s, "eth3", "opt2", None, "static").await;
        assert_eq!(reply_wans(&s).await.unwrap().len(), 2);
        sqlx::query(
            "INSERT INTO route_gateways (name, interface, updated_at) VALUES ('W3', '@opt2', 0)",
        )
        .execute(s.pool().unwrap())
        .await
        .unwrap();
        assert_eq!(reply_wans(&s).await.unwrap().len(), 3);
        // the off switch (interfaces.reply_to), per interface
        sqlx::query("UPDATE interfaces SET reply_to = 0 WHERE name = 'eth3'")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        assert_eq!(reply_wans(&s).await.unwrap().len(), 2);
        sqlx::query("UPDATE interfaces SET reply_to = 0 WHERE name = 'eth2'")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        assert!(
            reply_wans(&s).await.unwrap().is_empty(),
            "back to one uplink"
        );
        // disabled interfaces are no uplink
        sqlx::query("UPDATE interfaces SET reply_to = 1, enabled = 0 WHERE name = 'eth2'")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        assert!(!reply_wans(&s)
            .await
            .unwrap()
            .iter()
            .any(|x| x.dev == "eth2"));
    }
}
