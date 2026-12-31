//! Device segmentation, shared by the web page (`/api/segmentation/...`) and `patronus segmentation ...`:
//! groups, devices, links, one-way service rules, the per-segment isolation switch, the parental time limits,
//! the DNS policies and the per-device Wi-Fi credentials. Same contract as every LAN page: validate ->
//! snapshot -> write the store -> run the appliers -> on failure restore the tables and re-apply the
//! previous state. The web handlers and the command line call these methods; only the actor differs.
//!
//! Turning isolation on for a segment adopts the devices already on it into the built-in `home` group
//! first, so day one behaves exactly as before.

use crate::lan_ops::LanOps;
use patronus_config::seg::{self, Discovered};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn e(e: patronus_core::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

/// Appliers a segmentation change must run, in order: L2 settings, DHCP
/// reservations, the firewall (which renders the nft table: a revoked device
/// is cut here first, established connections included), then the Wi-Fi
/// access point (PSK entries leave / join live; a revoked station is
/// deauthenticated). Appliers a build does not have are skipped.
pub const APPLIERS: &[&str] = &["segmentation", "dhcp", "firewall", "wifi"];

/// `ip -4 neigh show` lines -> (ip, device, mac) of entries that resolved.
pub fn parse_neigh(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let Some(ip) = f.first() else { continue };
        let (mut dev, mut mac) = (None, None);
        let mut i = 1;
        while i + 1 < f.len() {
            match f[i] {
                "dev" => dev = Some(f[i + 1]),
                "lladdr" => mac = Some(f[i + 1]),
                _ => {}
            }
            i += 1;
        }
        let state = f.last().copied().unwrap_or("");
        if matches!(state, "FAILED" | "INCOMPLETE") {
            continue;
        }
        if let (Some(d), Some(m)) = (dev, mac) {
            out.push((ip.to_string(), d.to_string(), m.to_ascii_lowercase()));
        }
    }
    out
}

impl LanOps {
    /// Hosts currently on the network: DHCP leases and the neighbour table.
    pub async fn seg_seen(&self) -> Vec<Discovered> {
        let mut found: Vec<Discovered> = Vec::new();
        #[cfg(feature = "dhcp")]
        if let Ok(ls) = crate::dhcp::leases(&self.store, &crate::lan::LanEnv::system()).await {
            for l in ls {
                if l.family == "ipv4" && l.state == "active" {
                    found.push(Discovered {
                        mac: l.mac.to_ascii_lowercase(),
                        ip: l.ip,
                        hostname: l.hostname,
                    });
                }
            }
        }
        if let Ok(o) = std::process::Command::new("ip")
            .args(["-4", "neigh", "show"])
            .output()
        {
            for (ip, _dev, mac) in parse_neigh(&String::from_utf8_lossy(&o.stdout)) {
                if !found.iter().any(|f| f.mac == mac) {
                    found.push(Discovered {
                        mac,
                        ip,
                        hostname: None,
                    });
                }
            }
        }
        found
    }

    /// Segments the UI offers: every role that carries a LAN-side interface
    /// (everything but WAN) plus anything already recorded.
    pub async fn seg_candidates(&self) -> anyhow::Result<Vec<String>> {
        let mut v: BTreeSet<String> = BTreeSet::new();
        for (_, role) in self.store.interface_roles().await.map_err(e)? {
            if role != "wan" && !role.starts_with("wan") {
                v.insert(format!("@{role}"));
            }
        }
        for s in seg::list_segments(&self.store).await.map_err(e)? {
            v.insert(s.segment);
        }
        Ok(v.into_iter().collect())
    }

    pub async fn seg_overview(&self) -> anyhow::Result<Value> {
        let s = &*self.store;
        let recorded = seg::list_segments(s).await.map_err(e)?;
        let mut segments = Vec::new();
        for name in self.seg_candidates().await? {
            let rec = recorded.iter().find(|r| r.segment == name);
            let ifaces = seg::resolve_segment(s, &name).await.map_err(e)?;
            let (nets, _) = seg::segment_v4(s, &name).await.map_err(e)?;
            segments.push(json!({
                "segment": name,
                "enabled": rec.map(|r| r.enabled).unwrap_or(false),
                "adopted_at": rec.and_then(|r| r.adopted_at),
                "interfaces": ifaces,
                "subnets": nets.iter().map(|n| n.cidr()).collect::<Vec<_>>(),
            }));
        }
        let rules = patronus_firewall::seg_rules::seg_rules(s)
            .await
            .map_err(e)?;
        Ok(json!({
            "segments": segments,
            "groups": seg::list_groups(s).await.map_err(e)?,
            "devices": seg::list_devices(s).await.map_err(e)?,
            "links": seg::list_links(s).await.map_err(e)?,
            "services": seg::list_services(s).await.map_err(e)?,
            "enforced": rules.active,
            "enforced_devices": rules.devices,
            "warnings": rules.warnings,
            "l2": self.status("segmentation").await?,
            "notes": {
                "opt_in": "Nothing is isolated until you switch a segment on; switching on adopts every device now on it into the group 'home' (which may talk to itself and the internet), so day one behaves as before.",
                "wired": "Wired devices behind an unmanaged switch share one switch port: the switch forwards between them without the router, so they cannot be isolated from each other. Put them in one group, or connect them to ports of this router / a managed switch with port isolation.",
                "ipv6": "IPv6 between devices of a segment is denied while isolation is on; an unknown MAC forwards no IPv6. Per-address IPv6 binding is not done yet.",
            },
        }))
    }

    /// Hosts on the network that are not devices yet.
    pub async fn seg_discovered(&self) -> anyhow::Result<Value> {
        let s = &*self.store;
        let known: BTreeSet<String> = seg::list_devices(s)
            .await
            .map_err(e)?
            .into_iter()
            .filter_map(|d| d.mac)
            .collect();
        let mut out = Vec::new();
        let cands = self.seg_candidates().await?;
        for f in self.seg_seen().await {
            if known.contains(&f.mac) {
                continue;
            }
            let Ok(ip) = f.ip.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            for c in &cands {
                let (nets, own) = seg::segment_v4(s, c).await.map_err(e)?;
                if !own.contains(&ip) && nets.iter().any(|n| n.contains(ip)) {
                    out.push(
                        json!({"mac": f.mac, "ip": f.ip, "hostname": f.hostname, "segment": c}),
                    );
                    break;
                }
            }
        }
        Ok(json!(out))
    }

    pub async fn seg_preview(&self) -> anyhow::Result<Value> {
        let r = patronus_firewall::seg_rules::seg_rules(&self.store)
            .await
            .map_err(e)?;
        Ok(
            json!({"script": r.script, "warnings": r.warnings, "active": r.active, "devices": r.devices}),
        )
    }

    pub async fn seg_group_save(&self, id: Option<i64>, i: seg::GroupInput) -> anyhow::Result<i64> {
        let _g = self.edit.lock().await;
        let what = format!("segmentation group {}", i.name);
        let snap = self.begin(&what).await?;
        let id = match id {
            Some(id) => {
                seg::update_group(&self.store, id, &i).await.map_err(e)?;
                id
            }
            None => seg::create_group(&self.store, &i).await.map_err(e)?,
        };
        self.commit(&what, snap, APPLIERS).await?;
        Ok(id)
    }

    pub async fn seg_group_delete(&self, id: i64) -> anyhow::Result<()> {
        let _g = self.edit.lock().await;
        let what = format!("delete segmentation group {id}");
        let snap = self.begin(&what).await?;
        seg::delete_group(&self.store, id).await.map_err(e)?;
        self.commit(&what, snap, APPLIERS).await
    }

    pub async fn seg_device_create(&self, i: seg::DeviceInput) -> anyhow::Result<seg::Device> {
        let _g = self.edit.lock().await;
        let what = format!("segmentation device {}", i.name);
        let snap = self.begin(&what).await?;
        let d = seg::create_device(&self.store, &i).await.map_err(e)?;
        self.commit(&what, snap, APPLIERS).await?;
        Ok(d)
    }

    pub async fn seg_device_update(
        &self,
        id: i64,
        name: Option<String>,
        group: Option<String>,
        note: Option<String>,
    ) -> anyhow::Result<seg::Device> {
        let _g = self.edit.lock().await;
        let what = format!("change segmentation device {id}");
        let snap = self.begin(&what).await?;
        let d = seg::update_device(
            &self.store,
            id,
            name.as_deref(),
            group.as_deref(),
            note.as_deref(),
        )
        .await
        .map_err(e)?;
        self.commit(&what, snap, APPLIERS).await?;
        Ok(d)
    }

    /// Revoke: the nft table is re-rendered and loaded in one transaction, so
    /// the device is cut at once, established connections included.
    pub async fn seg_device_revoke(&self, id: i64) -> anyhow::Result<seg::Device> {
        let _g = self.edit.lock().await;
        let what = format!("revoke segmentation device {id}");
        let snap = self.begin(&what).await?;
        let d = seg::revoke_device(&self.store, id).await.map_err(e)?;
        self.commit(&what, snap, APPLIERS).await?;
        Ok(d)
    }

    pub async fn seg_device_delete(&self, id: i64) -> anyhow::Result<()> {
        let _g = self.edit.lock().await;
        let what = format!("delete segmentation device {id}");
        let snap = self.begin(&what).await?;
        seg::delete_device(&self.store, id).await.map_err(e)?;
        self.commit(&what, snap, APPLIERS).await
    }

    pub async fn seg_link_add(&self, a: &str, b: &str) -> anyhow::Result<i64> {
        let _g = self.edit.lock().await;
        let what = format!("link groups {a} and {b}");
        let snap = self.begin(&what).await?;
        let id = seg::add_link(&self.store, a, b).await.map_err(e)?;
        self.commit(&what, snap, APPLIERS).await?;
        Ok(id)
    }

    pub async fn seg_link_delete(&self, id: i64) -> anyhow::Result<()> {
        let _g = self.edit.lock().await;
        let what = format!("delete group link {id}");
        let snap = self.begin(&what).await?;
        seg::delete_link(&self.store, id).await.map_err(e)?;
        self.commit(&what, snap, APPLIERS).await
    }

    pub async fn seg_service_add(&self, i: seg::ServiceInput) -> anyhow::Result<i64> {
        let _g = self.edit.lock().await;
        let what = format!("segmentation service {}", i.name);
        let snap = self.begin(&what).await?;
        let id = seg::add_service(&self.store, &i).await.map_err(e)?;
        self.commit(&what, snap, APPLIERS).await?;
        Ok(id)
    }

    pub async fn seg_service_delete(&self, id: i64) -> anyhow::Result<()> {
        let _g = self.edit.lock().await;
        let what = format!("delete segmentation service {id}");
        let snap = self.begin(&what).await?;
        seg::delete_service(&self.store, id).await.map_err(e)?;
        self.commit(&what, snap, APPLIERS).await
    }

    /// Switch isolation on or off for one segment. Switching on adopts what is
    /// on the segment into `home` first (the admin's own machine included),
    /// unless `adopt` is false.
    pub async fn seg_segment_set(
        &self,
        segment: &str,
        enabled: bool,
        adopt: bool,
    ) -> anyhow::Result<Value> {
        let segment = seg::check_segment(segment).map_err(e)?;
        let seen = if enabled && adopt {
            self.seg_seen().await
        } else {
            Vec::new()
        };
        let _g = self.edit.lock().await;
        let what = format!(
            "segmentation {} on {segment}",
            if enabled { "on" } else { "off" }
        );
        let snap = self.begin(&what).await?;
        let mut report = None;
        if enabled && adopt {
            report = Some(
                seg::adopt(&self.store, &segment, &seen, None)
                    .await
                    .map_err(e)?,
            );
        }
        seg::set_segment_enabled(&self.store, &segment, enabled)
            .await
            .map_err(e)?;
        self.commit(&what, snap, APPLIERS).await?;
        Ok(json!({"segment": segment, "enabled": enabled, "adoption": report}))
    }

    /// Approve one discovered host into `group`.
    pub async fn seg_adopt_host(
        &self,
        mac: &str,
        name: Option<String>,
        group: Option<String>,
        segment: Option<String>,
    ) -> anyhow::Result<seg::Device> {
        let mac = seg::norm_mac(mac).map_err(e)?;
        let found = self
            .seg_seen()
            .await
            .into_iter()
            .find(|f| f.mac == mac)
            .ok_or_else(|| anyhow::anyhow!("no host with MAC {mac} is on the network right now"))?;
        let segment = match segment {
            Some(s) => s,
            None => {
                let ip: std::net::Ipv4Addr = found
                    .ip
                    .parse()
                    .map_err(|_| anyhow::anyhow!("Invalid address {}", found.ip))?;
                let mut hit = None;
                for c in self.seg_candidates().await? {
                    let (nets, _) = seg::segment_v4(&self.store, &c).await.map_err(e)?;
                    if nets.iter().any(|n| n.contains(ip)) {
                        hit = Some(c);
                        break;
                    }
                }
                hit.ok_or_else(|| anyhow::anyhow!("Invalid host: {ip} is on no known segment"))?
            }
        };
        let _g = self.edit.lock().await;
        let what = format!("adopt {mac} into segmentation");
        let snap = self.begin(&what).await?;
        let d = seg::adopt_host(
            &self.store,
            &segment,
            &found,
            name.as_deref(),
            group.as_deref().unwrap_or(seg::GROUP_HOME),
        )
        .await
        .map_err(e)?;
        self.commit(&what, snap, APPLIERS).await?;
        Ok(d)
    }
}

// ---------------------------------------------------------------------------
// per-device Wi-Fi credentials (USE=wifi-ap)
// ---------------------------------------------------------------------------

#[cfg(feature = "wifi-ap")]
mod wifi_ops {
    use super::*;
    use patronus_config::seg::DeviceInput;
    use patronus_config::seg_wifi::{self, NetworkInput};
    use patronus_config::seg_wifi_chan;

    /// What the Wi-Fi page explains next to the lists (one source for the page and the command).
    pub const WIFI_NOTES: &[(&str, &str)] = &[
        ("wpa2", "WPA2 per-device passphrases are added and revoked live, without restarting the access point."),
        ("wpa3", "WPA3 (SAE) per-device passwords are read by hostapd only at start: adding, rotating or revoking one restarts the access point and every station reconnects for a few seconds. WPA2 is the default for that reason."),
        ("pending", "A device created without a MAC joins with its own passphrase once; the router learns its MAC at that join and binds the passphrase to it. Unused passphrases expire after 24 hours."),
        ("unknown", "'enrol' lets unknown devices join with a shared secret that grants nothing: they get an address and reach DHCP/DNS/ping only (quarantine) until you approve them."),
        ("auto_channel", "An automatic channel is measured when the radio starts (every channel is scanned the same way, our own traffic is subtracted, neighbouring access points cost points) and re-checked every night: the radio only moves when another channel is clearly and repeatedly better, by a channel switch announcement so connected devices follow without disconnecting. A driver without that feature moves by restarting the radio."),
        ("random_mac", "A phone that uses a new random MAC on every connection cannot be bound to a MAC: turn on 'fixed' or 'private per network' in its Wi-Fi settings."),
    ];

    /// The most minutes an old passphrase may keep working after a rotation.
    pub const MAX_GRACE_SECS: i64 = 7 * 86400;

    impl LanOps {
        /// "Re-check now" for an automatic channel: the network's channel service runs the same samples as the
        /// nightly check (hysteresis included) within seconds. Nothing is applied here.
        pub async fn wifi_chan_request(&self, id: i64) -> anyhow::Result<()> {
            seg_wifi_chan::request_recheck(&self.store, id)
                .await
                .map_err(e)
        }

        pub async fn wifi_overview(&self) -> anyhow::Result<Value> {
            let s = &*self.store;
            let networks = seg_wifi::list_networks(s).await.map_err(e)?;
            // why each automatic channel was chosen, and what happened since
            let mut channels = serde_json::Map::new();
            for n in networks.iter().filter(|n| n.channel == 0) {
                let state = seg_wifi_chan::get_state(s, n.id).await.map_err(e)?;
                let history = seg_wifi_chan::history(s, n.id, 50).await.map_err(e)?;
                channels.insert(
                    n.id.to_string(),
                    json!({"state": state, "history": history}),
                );
            }
            let notes: serde_json::Map<String, Value> = WIFI_NOTES
                .iter()
                .map(|(k, v)| ((*k).to_string(), json!(v)))
                .collect();
            Ok(json!({
                "channels": channels,
                "networks": networks,
                "credentials": seg_wifi::list_credentials(s).await.map_err(e)?,
                "status": self.status("wifi").await?,
                "notes": notes,
            }))
        }

        pub async fn wifi_network_save(
            &self,
            id: Option<i64>,
            i: NetworkInput,
        ) -> anyhow::Result<i64> {
            let _g = self.edit.lock().await;
            let what = format!("Wi-Fi network {}", i.name);
            let snap = self.begin(&what).await?;
            let id = match id {
                Some(id) => {
                    seg_wifi::update_network(&self.store, id, &i)
                        .await
                        .map_err(e)?;
                    id
                }
                None => seg_wifi::create_network(&self.store, &i).await.map_err(e)?,
            };
            self.commit(&what, snap, APPLIERS).await?;
            Ok(id)
        }

        pub async fn wifi_network_delete(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete Wi-Fi network {id}");
            let snap = self.begin(&what).await?;
            seg_wifi::delete_network(&self.store, id).await.map_err(e)?;
            self.commit(&what, snap, APPLIERS).await
        }

        /// New enrolment secret for `unknown_policy=enrol` (shown once).
        pub async fn wifi_enrol_rotate(&self, id: i64) -> anyhow::Result<Value> {
            let _g = self.edit.lock().await;
            let what = format!("rotate the enrolment secret of Wi-Fi network {id}");
            let snap = self.begin(&what).await?;
            let s = seg_wifi::rotate_enrol_secret(&self.store, id)
                .await
                .map_err(e)?;
            self.commit(&what, snap, APPLIERS).await?;
            Ok(json!({"secret": s}))
        }

        /// A device with its own passphrase; the secret is in the answer, once.
        pub async fn wifi_device_issue(
            &self,
            i: DeviceInput,
            network: &str,
        ) -> anyhow::Result<seg_wifi::Issued> {
            let _g = self.edit.lock().await;
            let what = format!("Wi-Fi device {}", i.name);
            let snap = self.begin(&what).await?;
            let issued = seg_wifi::create_wifi_device(&self.store, &i, network)
                .await
                .map_err(e)?;
            self.commit(&what, snap, APPLIERS).await?;
            Ok(issued)
        }

        pub async fn wifi_rotate_issue(
            &self,
            device_id: i64,
            grace_secs: i64,
        ) -> anyhow::Result<seg_wifi::Issued> {
            let _g = self.edit.lock().await;
            let what = format!("rotate the Wi-Fi passphrase of device {device_id}");
            let snap = self.begin(&what).await?;
            let issued =
                seg_wifi::rotate(&self.store, device_id, grace_secs.clamp(0, MAX_GRACE_SECS))
                    .await
                    .map_err(e)?;
            self.commit(&what, snap, APPLIERS).await?;
            Ok(issued)
        }

        pub async fn wifi_revoke_credential(&self, cred_id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("revoke Wi-Fi credential {cred_id}");
            let snap = self.begin(&what).await?;
            seg_wifi::revoke_credential(&self.store, cred_id)
                .await
                .map_err(e)?;
            self.commit(&what, snap, APPLIERS).await
        }

        /// A stored passphrase, its SSID and security (the caller is an administrator); audited.
        pub async fn wifi_reveal_secret(
            &self,
            cred_id: i64,
            user: &str,
        ) -> anyhow::Result<(String, String, String)> {
            let r = seg_wifi::reveal(&self.store, cred_id).await.map_err(e)?;
            self.store
                .audit(
                    user,
                    "reveal",
                    "wifi_credential",
                    Some(&cred_id.to_string()),
                    &Value::Null,
                )
                .await
                .map_err(e)?;
            Ok(r)
        }

        pub async fn wifi_enrol_reveal(
            &self,
            network_id: i64,
            user: &str,
        ) -> anyhow::Result<Value> {
            let secret = seg_wifi::enrol_secret(&self.store, network_id)
                .await
                .map_err(e)?;
            self.store
                .audit(
                    user,
                    "reveal",
                    "wifi_enrol_secret",
                    Some(&network_id.to_string()),
                    &Value::Null,
                )
                .await
                .map_err(e)?;
            Ok(json!({"secret": secret}))
        }

        /// Live stations of every running network, with the device they belong to.
        pub async fn wifi_stations(&self) -> anyhow::Result<Value> {
            let st = self.status("wifi").await?;
            let devices = seg::list_devices(&self.store).await.map_err(e)?;
            let mut out = Vec::new();
            for n in st["networks"].as_array().into_iter().flatten() {
                for s in n["stations"].as_array().into_iter().flatten() {
                    let mac = s["mac"].as_str().unwrap_or("");
                    let d = devices.iter().find(|d| d.mac.as_deref() == Some(mac));
                    out.push(json!({
                        "network": n["network"], "mac": mac, "authorized": s["authorized"],
                        "device": d.map(|d| d.name.clone()), "group": d.map(|d| d.group.clone()),
                    }));
                }
            }
            Ok(json!(out))
        }
    }
}
#[cfg(feature = "wifi-ap")]
pub use wifi_ops::{MAX_GRACE_SECS, WIFI_NOTES};

// ---------------------------------------------------------------------------
// DNS policies of devices and groups (needs the unbound resolver: feature `dns`)
// ---------------------------------------------------------------------------

#[cfg(feature = "dns")]
mod dns_ops {
    use super::*;
    use crate::seg_dns::{self, PolicyInput, RuleInput};
    use patronus_config::ConfigStore;

    /// What the page says about the limits of DNS filtering.
    pub const DNS_LIMITS: &str = "DNS-over-HTTPS cannot be blocked reliably: devices with a policy are redirected from port 53 and refused DNS-over-TLS (853); the family preset also answers the browsers' DoH canary names.";

    impl LanOps {
        pub async fn seg_dns_save_policy(
            &self,
            id: Option<i64>,
            i: PolicyInput,
        ) -> anyhow::Result<i64> {
            let _g = self.edit.lock().await;
            let what = format!("DNS policy {}", i.name.as_deref().unwrap_or("(edit)"));
            let snap = self.begin(&what).await?;
            let pid = match id {
                Some(id) => {
                    seg_dns::update_policy(&self.store, id, &i)
                        .await
                        .map_err(e)?;
                    id
                }
                None => seg_dns::create_policy(&self.store, &i).await.map_err(e)?,
            };
            self.commit(&what, snap, &["dns"]).await?;
            Ok(pid)
        }

        pub async fn seg_dns_delete_policy(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DNS policy {id}");
            let snap = self.begin(&what).await?;
            // the assignments live in the segmentation tables, which the LAN
            // undo does not cover: remember who used the policy
            let users = policy_users(&self.store, id).await;
            seg_dns::delete_policy(&self.store, id).await.map_err(e)?;
            if let Err(err) = self.commit(&what, snap, &["dns"]).await {
                for (kind, uid) in users {
                    let _ = seg_dns::assign(&self.store, kind, uid, Some(id)).await;
                }
                return Err(err);
            }
            Ok(())
        }

        pub async fn seg_dns_add_rule(&self, policy: i64, i: RuleInput) -> anyhow::Result<i64> {
            let _g = self.edit.lock().await;
            let what = format!("DNS rule {} {}", i.action, i.domain);
            let snap = self.begin(&what).await?;
            let id = seg_dns::add_rule(&self.store, policy, &i)
                .await
                .map_err(e)?;
            self.commit(&what, snap, &["dns"]).await?;
            Ok(id)
        }

        pub async fn seg_dns_delete_rule(&self, policy: i64, rule: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("delete DNS rule {rule}");
            let snap = self.begin(&what).await?;
            seg_dns::delete_rule(&self.store, policy, rule)
                .await
                .map_err(e)?;
            self.commit(&what, snap, &["dns"]).await
        }

        pub async fn seg_dns_assign(
            &self,
            kind: &str,
            id: i64,
            policy: Option<i64>,
        ) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let what = format!("assign DNS policy to {kind} {id}");
            let before = seg_dns::assignment(&self.store, kind, id)
                .await
                .map_err(e)?;
            let snap = self.begin(&what).await?;
            seg_dns::assign(&self.store, kind, id, policy)
                .await
                .map_err(e)?;
            if let Err(err) = self.commit(&what, snap, &["dns"]).await {
                let _ = seg_dns::assign(&self.store, kind, id, before).await;
                return Err(err);
            }
            Ok(())
        }

        /// The query log file, how many rows it holds, which devices are filtered and the resolver's state.
        /// `last_ingest` is the last pass of the collector that runs inside the web service (the command
        /// line has none to show).
        pub async fn seg_dns_status(
            &self,
            last_ingest: Option<(i64, seg_dns::IngestStats)>,
        ) -> Value {
            let path = seg_dns::log_path();
            let meta = std::fs::metadata(&path).ok();
            let rows: i64 = match self.store.pool() {
                Ok(p) => sqlx::query_scalar("SELECT COUNT(*) FROM seg_dns_log")
                    .fetch_one(p)
                    .await
                    .unwrap_or(0),
                Err(_) => 0,
            };
            let clients = seg_dns::clients(&self.store).await.unwrap_or_default();
            let dns = self.status("dns").await.unwrap_or(json!({}));
            json!({
                "dns": dns,
                "enforced_devices": clients.len(),
                "log_file": path.to_string_lossy(),
                "log_file_exists": meta.is_some(),
                "log_file_bytes": meta.map(|m| m.len()),
                "log_rows": rows,
                "last_ingest": last_ingest.map(|(t, st)| json!({ "at": t, "lines": st.lines, "stored": st.stored })),
                "limits": DNS_LIMITS,
            })
        }

        pub async fn seg_dns_overview(&self) -> anyhow::Result<serde_json::Value> {
            let s = &*self.store;
            let policies = seg_dns::list_policies(s).await.map_err(e)?;
            let mut out = Vec::new();
            for p in policies {
                let rules = seg_dns::list_rules(s, p.id).await.map_err(e)?;
                let groups: Vec<String> = sqlx::query_scalar(
                    "SELECT name FROM seg_groups WHERE dns_policy_id = ? ORDER BY name",
                )
                .bind(p.id)
                .fetch_all(s.pool().map_err(e)?)
                .await
                .unwrap_or_default();
                let devices: Vec<String> = sqlx::query_scalar(
                    "SELECT name FROM seg_devices WHERE dns_policy_id = ? ORDER BY name",
                )
                .bind(p.id)
                .fetch_all(s.pool().map_err(e)?)
                .await
                .unwrap_or_default();
                let mut v = serde_json::to_value(&p)?;
                v["rules"] = serde_json::to_value(rules)?;
                v["groups"] = serde_json::json!(groups);
                v["devices"] = serde_json::json!(devices);
                out.push(v);
            }
            let clients = seg_dns::clients(s).await.map_err(e)?;
            Ok(serde_json::json!({
                "policies": out,
                "clients": clients,
                "status": self.status("dns").await?,
            }))
        }
    }

    async fn policy_users(store: &ConfigStore, id: i64) -> Vec<(&'static str, i64)> {
        let Ok(pool) = store.pool() else {
            return Vec::new();
        };
        let mut v = Vec::new();
        for (kind, table) in [("group", "seg_groups"), ("device", "seg_devices")] {
            let ids: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT id FROM {table} WHERE dns_policy_id = ?"
            )))
            .bind(id)
            .fetch_all(pool)
            .await
            .unwrap_or_default();
            v.extend(ids.into_iter().map(|i| (kind, i)));
        }
        v
    }
}
#[cfg(feature = "dns")]
pub use dns_ops::*;

// ---------------------------------------------------------------------------
// parental time limits: policies, assignment, "+N minutes today", pause and resume
// ---------------------------------------------------------------------------

mod time_ops {
    use super::*;
    use patronus_firewall::schedule;
    use patronus_firewall::seg_time::{self, PolicyIn};

    impl LanOps {
        /// Policies, who is limited and where each device stands now.
        pub async fn seg_time_overview(&self) -> anyhow::Result<Value> {
            let at = schedule::now();
            let p = seg_time::list_policies(&self.store).await.map_err(e)?;
            let u = seg_time::usage_overview(&self.store, at).await.map_err(e)?;
            Ok(json!({
                "policies": p,
                "usage": u,
                "now": at.format("%Y-%m-%d %H:%M").to_string(),
                "limited_devices": u.len(),
            }))
        }

        /// Run the firewall applier when this build has one (the first policy opens the "time's up" page
        /// port, the last one closes it).
        async fn time_firewall(&self, what: &str) {
            if let Some(fw) = self.appliers.get("firewall") {
                if let Err(err) = fw.apply(&self.store).await {
                    tracing::error!("firewall re-apply after {what}: {err}");
                }
            }
        }

        /// Move the nft sets to the stored state (no firewall reload).
        async fn time_applied(&self) -> anyhow::Result<()> {
            seg_time::refresh(&self.store)
                .await
                .map_err(|err| anyhow::anyhow!("saved, but not applied to nftables: {err}"))
        }

        pub async fn seg_time_create(&self, i: PolicyIn) -> anyhow::Result<i64> {
            let _g = self.edit.lock().await;
            let id = seg_time::create_policy(&self.store, &i).await.map_err(e)?;
            self.time_firewall("a time policy was created").await;
            let _ = seg_time::refresh(&self.store).await;
            Ok(id)
        }

        pub async fn seg_time_update(&self, id: i64, i: PolicyIn) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            seg_time::update_policy(&self.store, id, &i)
                .await
                .map_err(e)?;
            self.time_applied().await
        }

        pub async fn seg_time_delete(&self, id: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            seg_time::delete_policy(&self.store, id).await.map_err(e)?;
            self.time_firewall("a time policy was deleted").await;
            self.time_applied().await
        }

        pub async fn seg_time_assign(
            &self,
            kind: &str,
            id: i64,
            policy: Option<i64>,
        ) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            seg_time::assign(&self.store, kind, id, policy)
                .await
                .map_err(e)?;
            self.time_applied().await
        }

        /// The usage day of a device (depends on its policy's reset hour).
        async fn time_day_of(&self, device: i64) -> anyhow::Result<String> {
            let at = schedule::now();
            let t = seg_time::load_targets(&self.store).await.map_err(e)?;
            t.iter()
                .find(|t| t.device_id == device)
                .map(|t| seg_time::usage_day(at, t.policy.reset_hour))
                .ok_or_else(|| anyhow::anyhow!("device not found or it has no time policy"))
        }

        /// `+minutes` of time for the device today.
        pub async fn seg_time_bonus(&self, device: i64, minutes: i64) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let day = self.time_day_of(device).await?;
            seg_time::add_bonus(&self.store, &day, device, minutes)
                .await
                .map_err(e)?;
            self.time_applied().await
        }

        /// Pause (cut off at once) or resume the device's time.
        pub async fn seg_time_pause(&self, device: i64, on: bool) -> anyhow::Result<()> {
            let _g = self.edit.lock().await;
            let day = self.time_day_of(device).await?;
            seg_time::set_paused(&self.store, &day, device, on)
                .await
                .map_err(e)?;
            self.time_applied().await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_neighbour_table() {
        let t = "192.168.1.20 dev br0 lladdr AA:BB:CC:00:00:01 REACHABLE\n\
                 192.168.1.21 dev br0  FAILED\n\
                 192.168.1.22 dev br0 lladdr aa:bb:cc:00:00:02 STALE\n\
                 192.168.1.23 dev br0 INCOMPLETE\n\
                 garbage\n";
        let v = parse_neigh(t);
        assert_eq!(
            v,
            vec![
                (
                    "192.168.1.20".into(),
                    "br0".into(),
                    "aa:bb:cc:00:00:01".into()
                ),
                (
                    "192.168.1.22".into(),
                    "br0".into(),
                    "aa:bb:cc:00:00:02".into()
                ),
            ]
        );
    }
}
