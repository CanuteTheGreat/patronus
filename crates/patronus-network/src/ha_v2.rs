//! HA v2 applier (design-v2.md): renders the shared LAN identity from the store. **Off by default**: with `ha.v2` unset it does nothing,
//! and the legacy `ha::HaApplier` (which skips itself when `ha.v2` is on) keeps running exactly as before.
//!
//! What it writes: keepalived.conf of [`crate::ha_identity::render_keepalived`], the notify script, `ha-identity.conf` for the
//! `patronus-ha-identity` unit (egress filter, member sysctls, closed standby guard, keepalived supervisor). It starts the identity
//! unit BEFORE keepalived: the egress filter must exist before the first advertisement leaves (R1).
//!
//! The role change itself never goes through this applier. keepalived's notify script is the whole of it (see `ha_identity`).

use crate::ha::{self, ResolvedVip, KEEPALIVED_BIN, KEEPALIVED_CONF};
use crate::ha_identity as id;
use crate::lan::{self, LanEnv, ManagedFile};
use async_trait::async_trait;
use ipnetwork::IpNetwork;
use patronus_config::applier::{Applier, ApplyReport, Phase};
use patronus_config::store::ConfigStore;
use patronus_core::{Error, Result};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};

const IDENTITY_UNIT: &str = "patronus-ha-identity";
/// Default advert interval in ms; `design-v2.md` section 3 explains the choice, `ha.advert_ms` overrides it (10..=40950).
pub const DEFAULT_ADVERT_MS: u32 = 150;

/// Is HA v2 switched on (`ha.v2`)?
pub async fn enabled(store: &ConfigStore) -> bool {
    lan::settings_with_prefix(store, "ha.")
        .await
        .ok()
        .and_then(|m| m.get("ha.v2").cloned())
        .is_some_and(|v| lan::flag(&v))
}

async fn advert_ms(store: &ConfigStore) -> u32 {
    lan::settings_with_prefix(store, "ha.")
        .await
        .ok()
        .and_then(|m| m.get("ha.advert_ms").and_then(|v| v.trim().parse().ok()))
        .filter(|v| (10..=40_950).contains(v))
        .unwrap_or(DEFAULT_ADVERT_MS)
}

/// Pure: the identity of the pair from the resolved virtual IPs. All carp VIPs must sit on one device with one VRID.
pub fn derive_params(
    s: &ha::Settings,
    vips: &[ResolvedVip],
    router_id: &str,
    own_v4: Option<Ipv4Addr>,
    advert_ms: u32,
    track: &[String],
) -> Result<id::Params> {
    let first = vips
        .first()
        .ok_or_else(|| Error::Config("HA v2: no virtual IP".into()))?;
    if vips
        .iter()
        .any(|v| v.dev != first.dev || v.vrid != first.vrid)
    {
        return Err(Error::Config(
            "HA v2: all virtual IPs must be on one interface with one VRID (one shared identity)"
                .into(),
        ));
    }
    let (mut v4, mut v6) = (vec![], vec![]);
    for v in vips {
        match v.net {
            IpNetwork::V4(n) => v4.push((n.ip(), n.prefix())),
            IpNetwork::V6(n) => {
                // fe80::1 is the identity's own; a configured one is the same thing
                if n.ip() != id::ROUTER_LL {
                    v6.push((n.ip(), n.prefix()))
                }
            }
        }
    }
    let unicast = match (
        own_v4,
        s.peer.as_deref().and_then(|p| p.parse::<Ipv4Addr>().ok()),
    ) {
        (Some(src), Some(peer)) => Some((src, peer)),
        _ => None,
    };
    Ok(id::Params {
        base_dev: first.dev.clone(),
        vrid: first.vrid,
        priority: if s.maintenance {
            ha::MAINTENANCE_PRIORITY
        } else {
            s.priority
        },
        advert_ms,
        preempt: s.preempt,
        unicast,
        v4,
        v6,
        track: track.iter().filter(|t| **t == first.dev).cloned().collect(),
        router_id: router_id.to_string(),
        notify_script: id::NOTIFY_PATH.to_string(),
    })
}

pub struct HaV2Applier {
    env: LanEnv,
}

impl HaV2Applier {
    pub fn new(env: LanEnv) -> Self {
        Self { env }
    }

    fn own_v4(&self, dev: &str, vips: &[ResolvedVip]) -> Option<Ipv4Addr> {
        self.env
            .addrs()
            .ok()?
            .into_iter()
            .filter(|a| a.ifname == dev)
            .filter_map(|a| match a.addr {
                IpAddr::V4(x) if !x.is_loopback() => Some(x),
                _ => None,
            })
            .find(|a| {
                !vips
                    .iter()
                    .any(|v| v.dev == dev && v.net.ip() == IpAddr::V4(*a))
            })
    }

    fn file(path: &'static str, content: String, mode: u32) -> ManagedFile {
        ManagedFile {
            path,
            content,
            mode,
            group: None,
            check: None,
        }
    }
}

#[async_trait]
impl Applier for HaV2Applier {
    fn name(&self) -> &'static str {
        "ha-v2"
    }

    fn phase(&self) -> Phase {
        Phase::Services
    }

    async fn apply(&self, store: &ConfigStore) -> Result<ApplyReport> {
        let mut rep = ApplyReport::default();
        if !enabled(store).await {
            // v2 is off: nothing of ours exists, nothing to do. The identity unit is retired only if we ever installed its conf.
            if lan::is_managed(&self.env, id::CONF_FILE) {
                self.env.services.disable(IDENTITY_UNIT)?;
                if self.env.services.is_running(IDENTITY_UNIT) {
                    self.env.services.stop(IDENTITY_UNIT)?;
                }
                let _ = std::fs::remove_file(self.env.path(id::CONF_FILE));
                rep.applied("HA v2 off: identity unit stopped");
            }
            return Ok(rep);
        }
        let s = ha::settings(store).await?;
        let (carp, _alias, warnings) = ha::resolve_vips(store).await?;
        for w in warnings {
            rep.warn(w);
        }
        if !s.enabled || carp.is_empty() {
            rep.applied("HA v2 is on but HA is off or has no virtual IP");
            return Ok(rep);
        }
        if !self.env.has_binary(KEEPALIVED_BIN) {
            return Err(Error::Service(
                "HA v2 needs keepalived but /usr/sbin/keepalived is not installed".into(),
            )
            .tag_missing("keepalived"));
        }
        let hostname = std::fs::read_to_string(self.env.path("/etc/hostname"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut track = vec![];
        for role in ["lan"] {
            if let Ok(v) = store.interfaces_with_role(role).await {
                track.extend(v);
            }
        }
        let dev = carp[0].dev.clone();
        let own = self.own_v4(&dev, &carp);
        let p = derive_params(
            &s,
            &carp,
            if hostname.is_empty() {
                "patronus"
            } else {
                &hostname
            },
            own,
            advert_ms(store).await,
            &track,
        )?;
        let ka = id::render_keepalived(&p).map_err(Error::Config)?;
        lan::ensure_dir(&self.env, "/etc/patronus", 0o750, None);
        lan::ensure_dir(&self.env, "/etc/keepalived", 0o755, None);
        lan::ensure_dir(&self.env, "/usr/libexec/patronus", 0o755, None);
        let notify = lan::install(
            &self.env,
            &Self::file(id::NOTIFY_PATH, id::render_notify(&p), 0o750),
        )?;
        let conf = lan::install(
            &self.env,
            &Self::file(id::CONF_FILE, id::render_conf(&p.base_dev, p.vrid), 0o640),
        )?;
        let kchanged = lan::install(&self.env, &Self::file(KEEPALIVED_CONF, ka, 0o644))?;
        if notify || conf || kchanged {
            rep.applied("wrote the HA v2 identity files");
        }
        // 1. the identity unit (egress filter, sysctls, closed guard, supervisor) BEFORE keepalived
        self.env.services.enable(IDENTITY_UNIT)?;
        if conf || !self.env.services.is_running(IDENTITY_UNIT) {
            self.env.services.restart(IDENTITY_UNIT)?;
            rep.applied("started the HA v2 identity unit");
        }
        // keepalived 2.3.4 stays in FAULT for good when it starts while the link-local is tentative: wait for DAD
        if !id::wait_link_local(&p.base_dev, 10_000).await {
            rep.warn(format!(
                "{} has no usable IPv6 link-local address after 10 s: keepalived's IPv6 instance may stay in FAULT",
                p.base_dev
            ));
        }
        // 2. keepalived: a config change is a reload (SIGHUP keeps the addresses), never a restart of a running one
        if kchanged && self.env.services.is_running("keepalived") {
            let reloaded = ["/run/keepalived.pid", "/var/run/keepalived.pid"]
                .iter()
                .any(|f| {
                    std::fs::read_to_string(self.env.path(f))
                        .ok()
                        .and_then(|t| t.trim().parse::<i32>().ok())
                        .is_some_and(|pid| {
                            nix::sys::signal::kill(
                                nix::unistd::Pid::from_raw(pid),
                                nix::sys::signal::Signal::SIGHUP,
                            )
                            .is_ok()
                        })
                });
            if reloaded {
                rep.applied("keepalived reloaded (SIGHUP, no address flap)");
            } else {
                self.env.services.restart("keepalived")?;
                rep.applied("keepalived restarted with the new config");
            }
        } else {
            lan::reconcile(
                &self.env,
                "keepalived",
                true,
                false,
                KEEPALIVED_CONF,
                &mut rep,
            )?;
        }
        Ok(rep)
    }

    async fn render(&self, store: &ConfigStore) -> Result<String> {
        if !enabled(store).await {
            return Ok("# HA v2 is off\n".into());
        }
        let s = ha::settings(store).await?;
        let (carp, _, _) = ha::resolve_vips(store).await?;
        if !s.enabled || carp.is_empty() {
            return Ok("# HA v2: HA is off or has no virtual IP\n".into());
        }
        let dev = carp[0].dev.clone();
        let own = self.own_v4(&dev, &carp);
        let p = derive_params(&s, &carp, "patronus", own, advert_ms(store).await, &[])?;
        Ok(format!(
            "## {KEEPALIVED_CONF}\n{}\n## {}\n{}",
            id::render_keepalived(&p).map_err(Error::Config)?,
            id::NOTIFY_PATH,
            id::render_notify(&p)
        ))
    }

    async fn status(&self, store: &ConfigStore) -> Result<Value> {
        Ok(
            json!({"v2": enabled(store).await, "identity_unit": self.env.services.is_running(IDENTITY_UNIT)}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vip(addr: &str, dev: &str, vrid: u8) -> ResolvedVip {
        ResolvedVip {
            name: "v".into(),
            dev: dev.into(),
            net: addr.parse().unwrap(),
            vrid,
        }
    }

    #[test]
    fn params_split_the_families_and_drop_the_identitys_own_link_local() {
        let s = ha::Settings {
            peer: Some("10.0.0.3".into()),
            ..Default::default()
        };
        let vips = [
            vip("10.0.0.1/24", "lan0", 51),
            vip("fd00::1/64", "lan0", 51),
            vip("fe80::1/64", "lan0", 51),
        ];
        let p = derive_params(
            &s,
            &vips,
            "r",
            Some("10.0.0.2".parse().unwrap()),
            150,
            &["lan0".into(), "wan0".into()],
        )
        .unwrap();
        assert_eq!(p.v4, vec![("10.0.0.1".parse().unwrap(), 24)]);
        assert_eq!(
            p.v6,
            vec![("fd00::1".parse().unwrap(), 64)],
            "fe80::1 is rendered by the identity itself"
        );
        assert_eq!(
            p.unicast,
            Some(("10.0.0.2".parse().unwrap(), "10.0.0.3".parse().unwrap()))
        );
        assert_eq!(
            p.track,
            vec!["lan0".to_string()],
            "the WAN is the gate's business, not VRRP's"
        );
        assert_eq!(p.notify_script, id::NOTIFY_PATH);
        assert!(id::render_keepalived(&p).is_ok());
    }

    #[test]
    fn two_devices_or_two_vrids_are_refused() {
        let s = ha::Settings::default();
        assert!(derive_params(
            &s,
            &[
                vip("10.0.0.1/24", "lan0", 51),
                vip("10.1.0.1/24", "lan1", 51)
            ],
            "r",
            None,
            150,
            &[]
        )
        .is_err());
        assert!(derive_params(
            &s,
            &[
                vip("10.0.0.1/24", "lan0", 51),
                vip("10.0.1.1/24", "lan0", 52)
            ],
            "r",
            None,
            150,
            &[]
        )
        .is_err());
        assert!(derive_params(&s, &[], "r", None, 150, &[]).is_err());
    }

    #[test]
    fn maintenance_advertises_the_lowest_priority() {
        let s = ha::Settings {
            maintenance: true,
            ..Default::default()
        };
        let p = derive_params(&s, &[vip("10.0.0.1/24", "lan0", 51)], "r", None, 150, &[]).unwrap();
        assert_eq!(p.priority, ha::MAINTENANCE_PRIORITY);
    }
}
