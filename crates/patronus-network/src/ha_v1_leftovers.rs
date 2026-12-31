//! What a switched-off v1 pair leaves behind (docs/HA-MAINTENANCE.md: switch failover off, update, pair again).
//!
//! The way from the old failover to HA v2 is: switch failover off on the old version, update both routers, pair them again on the new
//! version. Nothing is converted. The old version leaves its operator file `/etc/patronus/ha-fence.site`, its virtual IPs (one VRID per
//! address family, which v2 refuses) and its `ha.*` settings behind, and, because the package replace removes the init script,
//! the old controller's processes may still run. `patronus ha-sync retire-v1` (run by the package update) calls `clear`: it stops
//! those processes, removes the old WAN guard tables and files, drops the shared WAN MAC from the interface settings (v2 puts it on the owner's port), withdraws the old shared router address from the LAN and empties the
//! old settings, so that the HA page starts clean and pairing on the new version has nothing old to trip over.
//! The site file goes LAST: a step that was interrupted runs again.

use crate::lan;
use patronus_config::store::ConfigStore;
use patronus_core::Result;

pub const SITE_FILE: &str = "/etc/patronus/ha-fence.site";
pub const FENCE_CONF: &str = "/etc/patronus/ha-fence.conf";
pub const SUPERVISOR: &str = "patronus-ha-fence";

/// Does this member carry the old failover's operator file?
pub fn present(env: &lan::LanEnv) -> bool {
    env.path(SITE_FILE).try_exists().unwrap_or(false)
}

/// Stop everything of the old controller and remove its files, tables and settings. Returns what was done.
pub async fn clear(env: &lan::LanEnv, store: &ConfigStore) -> Result<String> {
    if let Some(dev) = std::fs::read_to_string(env.path(FENCE_CONF))
        .ok()
        .as_deref()
        .and_then(crate::ha_ndisc::lan_dev_of_conf)
    {
        // blocking and short: the clients must hear it before the old address disappears
        crate::ha_ndisc::withdraw_shared_blocking(&dev);
    }
    let running = env.services.is_running(SUPERVISOR);
    let _ = env.services.disable(SUPERVISOR);
    if running {
        let _ = env.services.stop(SUPERVISOR);
    }
    // The package replace removed the init script: `rc-service stop` has nothing to call, the supervisor (and the old controller and
    // the keepalived it started from /run/patronus/ha-keepalived.conf) keep running. Supervisor first, so that nothing is respawned.
    for pids in [
        v1_pids(&V1_SUPERVISOR),
        v1_pids(&V1_CONTROLLER),
        v1_pids(&V1_KEEPALIVED),
    ] {
        term_then_kill(&pids);
    }
    let _ = std::fs::remove_file(env.path(FENCE_CONF));
    for t in ["patronus_ha_fence", "patronus_ha_vrrp"] {
        let _ = std::process::Command::new("nft")
            .args(["delete", "table", "netdev", t])
            .output();
    }
    // The old failover cloned the shared WAN MAC (site file `wan_mac`) onto the port, and the interface settings may carry it: on both routers
    // that makes two owners of the line. v2 puts the shared MAC on the owner's port itself, so the setting goes (the member's own MAC is back).
    let site = std::fs::read_to_string(env.path(SITE_FILE)).unwrap_or_default();
    let shared = site
        .lines()
        .find_map(|l| l.trim().strip_prefix("wan_mac="))
        .and_then(|m| crate::netconf::normalize_mac(m.trim()).ok());
    if let Some(shared) = shared {
        let mut cfg = crate::netconf::NetConfig::load(store).await?;
        let mut changed = false;
        for i in cfg.interfaces.iter_mut() {
            let mine = i
                .mac
                .as_deref()
                .and_then(|m| crate::netconf::normalize_mac(m).ok());
            if mine.as_deref() == Some(shared.as_str()) {
                i.mac = None;
                changed = true;
            }
        }
        if changed {
            cfg.save(store).await?;
        }
    }
    for v in crate::ha::list_vips(store).await? {
        crate::ha::delete_vip(store, v.id).await?;
    }
    for k in lan::settings_with_prefix(store, "ha.").await?.keys() {
        lan::delete_setting(store, k).await?;
    }
    std::fs::remove_file(env.path(SITE_FILE))
        .map_err(|e| patronus_core::Error::Config(format!("cannot remove {SITE_FILE}: {e}")))?;
    Ok("the old failover (v1) was switched off: its processes, files, virtual IPs and settings are gone; pair the routers again (docs/HA-MAINTENANCE.md)".into())
}

/// How the old controller's processes look in /proc/PID/cmdline.
struct Match {
    exe: &'static str,
    arg1: &'static str,
    /// a later argument that must be there too
    also: Option<&'static str>,
}
const V1_SUPERVISOR: Match = Match {
    exe: "supervise-daemon",
    arg1: SUPERVISOR,
    also: None,
};
const V1_CONTROLLER: Match = Match {
    exe: "patronus",
    arg1: "ha-fence",
    also: Some("run"),
};
const V1_KEEPALIVED: Match = Match {
    exe: "keepalived",
    arg1: "-f",
    also: Some("/run/patronus/ha-keepalived.conf"),
};

/// Process ids whose command line matches (read from /proc, no pattern matching on our own command line).
fn v1_pids(m: &Match) -> Vec<i32> {
    let me = std::process::id() as i32;
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return vec![];
    };
    rd.flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|p| *p != me)
        .filter(|p| {
            let Ok(raw) = std::fs::read(format!("/proc/{p}/cmdline")) else {
                return false;
            };
            let args: Vec<&[u8]> = raw.split(|b| *b == 0).filter(|a| !a.is_empty()).collect();
            let base = |a: &[u8]| {
                String::from_utf8_lossy(a)
                    .rsplit('/')
                    .next()
                    .unwrap_or_default()
                    .to_string()
            };
            let text = |a: &[u8]| String::from_utf8_lossy(a).to_string();
            args.len() >= 2
                && base(args[0]) == m.exe
                && text(args[1]) == m.arg1
                && m.also
                    .is_none_or(|x| args[2..].iter().any(|a| text(a) == x))
        })
        .collect()
}

fn term_then_kill(pids: &[i32]) {
    for p in pids {
        // SAFETY: plain kill(2) of a process id read from /proc
        unsafe { libc::kill(*p, libc::SIGTERM) };
    }
    for _ in 0..30 {
        if pids
            .iter()
            .all(|p| !std::path::Path::new(&format!("/proc/{p}")).exists())
        {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    for p in pids {
        // SAFETY: as above
        unsafe { libc::kill(*p, libc::SIGKILL) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ha::{list_vips, save_settings, save_vip, SettingsInput, VipInput};
    use crate::lan::testutil;

    #[tokio::test]
    async fn a_switched_off_old_pair_leaves_nothing_behind_after_the_update() {
        let t = testutil::env(&[]);
        let s = testutil::store().await;
        save_vip(
            &s,
            None,
            &VipInput {
                name: Some("gw".into()),
                interface: Some("@lan".into()),
                address: Some("192.168.50.1/24".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        save_settings(
            &s,
            &SettingsInput {
                enabled: Some(false),
                priority: Some(150),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(!present(&t.env));
        let site = t.env.path(SITE_FILE);
        std::fs::create_dir_all(site.parent().unwrap()).unwrap();
        std::fs::write(
            &site,
            "node=a\nwan_dev=rtr-wan\nwan_mac=aa:01:99:8b:4c:6f\n",
        )
        .unwrap();
        let mut cfg = crate::netconf::NetConfig::default();
        cfg.iface_mut("rtr-wan").mac = Some("AA:01:99:8B:4C:6F".into());
        cfg.iface_mut("rtr-lan").mac = Some("02:00:00:00:00:01".into());
        cfg.save(&s).await.unwrap();
        std::fs::write(t.env.path(FENCE_CONF), "x\n").unwrap();
        assert!(present(&t.env));
        let said = clear(&t.env, &s).await.unwrap();
        assert!(said.contains("old failover"), "{said}");
        assert!(
            !present(&t.env),
            "the operator file of the old failover is gone"
        );
        assert!(!t.env.path(FENCE_CONF).exists());
        let cfg = crate::netconf::NetConfig::load(&s).await.unwrap();
        assert_eq!(
            cfg.iface("rtr-wan").and_then(|i| i.mac.clone()),
            None,
            "the cloned shared MAC is not a setting any more"
        );
        assert_eq!(
            cfg.iface("rtr-lan").and_then(|i| i.mac.clone()).as_deref(),
            Some("02:00:00:00:00:01"),
            "another port's own MAC setting stays"
        );
        assert!(list_vips(&s).await.unwrap().is_empty());
        assert!(lan::settings_with_prefix(&s, "ha.")
            .await
            .unwrap()
            .is_empty());
    }
}
