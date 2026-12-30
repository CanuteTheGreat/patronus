//! `patronus ha-identity`: the hand-started pieces of the HA v2 LAN identity (design-v2.md). Not called by anything unless
//! `ha.v2` is on.
use anyhow::anyhow;
use clap::Subcommand;
use patronus_network::ha_identity as id;

#[derive(Subcommand)]
pub enum HaIdentityCommands {
    /// Render keepalived.conf of a member to stdout
    Render {
        /// Base address of the pair (shared LAN address)
        #[arg(long)]
        base: String,
        /// VRRP router id (1-255)
        #[arg(long)]
        vrid: u8,
        /// VRRP priority of this member
        #[arg(long, default_value_t = 100)]
        priority: u8,
        /// Advertisement interval in milliseconds
        #[arg(long, default_value_t = 150)]
        advert_ms: u32,
        /// gateway address with prefix, repeatable (v4 and v6 mixed; fe80::1 is always added)
        #[arg(long = "vip")]
        vips: Vec<String>,
        /// this member's own v4 address and the peer's (unicast VRRP)
        #[arg(long)]
        unicast_src: Option<std::net::Ipv4Addr>,
        /// Address of the peer (unicast VRRP)
        #[arg(long)]
        unicast_peer: Option<std::net::Ipv4Addr>,
        /// Router id for keepalived
        #[arg(long, default_value = "member")]
        router_id: String,
        /// Do not take the master role back
        #[arg(long)]
        no_preempt: bool,
        /// path of the notify script keepalived runs (see `notify-script`)
        #[arg(long, default_value = "/usr/libexec/patronus/ha-v2-notify")]
        notify_script: String,
    },
    /// Keep restarting the WAN client until the WAN has an IPv4 address and a default route (started by the notify script on MASTER)
    WanWatch {
        /// WAN port to watch
        #[arg(long)]
        wan: String,
        /// Status file of the WAN gate
        #[arg(long, default_value = "/run/patronus/ha-gate/status")]
        gate_status: String,
        /// the WAN port's MAC was just changed: the client must start again whatever the WAN looks like
        #[arg(long)]
        restart_first: bool,
    },
    /// Give the WAN port the MAC its role needs: MASTER the shared one, every other state its own (prints `changed` or `unchanged`)
    WanMac {
        /// WAN port
        #[arg(long)]
        wan: String,
        /// MAC address the master uses
        #[arg(long)]
        shared: String,
        /// This member's own MAC address
        #[arg(long)]
        own: Option<String>,
        /// the keepalived state: master, backup, fault, stop
        #[arg(long)]
        state: String,
    },
    /// The notify script of a member to stdout
    NotifyScript {
        /// VRRP router id (1-255)
        #[arg(long)]
        vrid: u8,
        /// virtual address ADDRESS/LEN (repeatable): with a v4 one the script asks the kernel what keepalived did, as in the product
        #[arg(long = "vip")]
        vips: Vec<String>,
    },
    /// sysctls, egress filter and the (closed) guard; run before keepalived starts
    Prepare {
        /// Base address of the pair (shared LAN address)
        #[arg(long)]
        base: String,
        /// VRRP router id (1-255)
        #[arg(long)]
        vrid: u8,
    },
    /// unsolicited neighbour advertisement with the router flag set for the shared address
    Announce {
        /// Network device to announce on
        dev: String,
        /// Address to announce
        target: std::net::Ipv6Addr,
        /// How many times to send it
        #[arg(long, default_value_t = 2)]
        repeat: u32,
    },
    /// ask every running radvd to advertise now (SIGUSR1)
    RaNow,
    /// measure this machine's scheduler stalls and print the advert interval it needs (design-v2.md section 3); stores nothing
    Calibrate {
        /// How long to measure
        #[arg(long, default_value_t = 15)]
        seconds: u64,
        /// the tick of the sampler in ms
        #[arg(long, default_value_t = 10)]
        tick_ms: u64,
    },
    /// the unit: prepare, then supervise (reads base= and vrid= from the file); never returns
    Run {
        /// Configuration file of the unit
        #[arg(long, default_value = id::CONF_FILE)]
        conf: String,
    },
    /// remove the virtual interfaces when keepalived dies alone; never returns
    Supervise {
        /// VRRP router id (1-255)
        #[arg(long)]
        vrid: u8,
        /// keepalived's main and VRRP child pid files
        #[arg(long, default_value = id::KEEPALIVED_PID)]
        pid: String,
        /// Process id of keepalived to watch
        #[arg(long, default_value = id::KEEPALIVED_VRRP_PID)]
        vrrp_pid: String,
    },
}

pub fn run(a: HaIdentityCommands) -> anyhow::Result<()> {
    match a {
        HaIdentityCommands::Render {
            base,
            vrid,
            priority,
            advert_ms,
            vips,
            unicast_src,
            unicast_peer,
            router_id,
            no_preempt,
            notify_script,
        } => {
            let (mut v4, mut v6) = (vec![], vec![]);
            for v in vips {
                let (a, l) = v
                    .split_once('/')
                    .ok_or_else(|| anyhow!("{v}: need ADDRESS/LEN"))?;
                let l: u8 = l.parse()?;
                match a.parse::<std::net::IpAddr>()? {
                    std::net::IpAddr::V4(x) => v4.push((x, l)),
                    std::net::IpAddr::V6(x) => v6.push((x, l)),
                }
            }
            let p = id::Params {
                base_dev: base,
                vrid,
                priority,
                advert_ms,
                preempt: !no_preempt,
                unicast: unicast_src.zip(unicast_peer),
                v4,
                v6,
                track: vec![],
                router_id,
                notify_script,
            };
            print!("{}", id::render_keepalived(&p).map_err(|e| anyhow!(e))?);
            Ok(())
        }
        HaIdentityCommands::WanWatch {
            wan,
            gate_status,
            restart_first,
        } => {
            patronus_network::ha_wanwatch::run(&wan, &gate_status, restart_first);
            Ok(())
        }
        HaIdentityCommands::WanMac {
            wan,
            shared,
            own,
            state,
        } => {
            let changed = id::apply_wan_mac(&wan, own.as_deref(), &shared, state == "master")
                .map_err(|e| anyhow!(e))?;
            println!("{}", if changed { "changed" } else { "unchanged" });
            Ok(())
        }
        HaIdentityCommands::NotifyScript { vrid, vips } => {
            let (mut v4, mut v6) = (vec![], vec![]);
            for v in vips {
                let (a, l) = v
                    .split_once('/')
                    .ok_or_else(|| anyhow!("{v}: need ADDRESS/LEN"))?;
                let l: u8 = l.parse()?;
                match a.parse::<std::net::IpAddr>()? {
                    std::net::IpAddr::V4(x) => v4.push((x, l)),
                    std::net::IpAddr::V6(x) => v6.push((x, l)),
                }
            }
            let p = id::Params {
                base_dev: String::new(),
                vrid,
                priority: 100,
                advert_ms: 150,
                preempt: true,
                unicast: None,
                v4,
                v6,
                track: vec![],
                router_id: String::new(),
                notify_script: String::new(),
            };
            print!("{}", id::render_notify(&p));
            Ok(())
        }
        HaIdentityCommands::Prepare { base, vrid } => {
            let p = id::Params {
                base_dev: base,
                vrid,
                priority: 100,
                advert_ms: 150,
                preempt: true,
                unicast: None,
                v4: vec![],
                v6: vec![],
                track: vec![],
                router_id: String::new(),
                notify_script: String::new(),
            };
            id::prepare(&p).map_err(|e| anyhow!(e))
        }
        HaIdentityCommands::Announce {
            dev,
            target,
            repeat,
        } => patronus_network::ha_ndisc::announce_router(&dev, target, repeat)
            .map_err(|e| anyhow!("{dev}: {e}")),
        HaIdentityCommands::Calibrate { seconds, tick_ms } => {
            use patronus_network::ha_calibrate as cal;
            let st = cal::measure(
                std::time::Duration::from_secs(seconds),
                std::time::Duration::from_millis(tick_ms),
                cal::tick_work,
            );
            let c = cal::choose(&st);
            println!("{}", cal::summary(&st, &c));
            println!("{}", c.reason);
            Ok(())
        }
        HaIdentityCommands::RaNow => {
            let n = id::ra_now();
            eprintln!("ha-identity: signalled {n} radvd");
            Ok(())
        }
        HaIdentityCommands::Run { conf } => id::run_unit(&conf)
            .map(|n| match n {})
            .map_err(|e| anyhow!(e)),
        HaIdentityCommands::Supervise {
            vrid,
            pid,
            vrrp_pid,
        } => id::supervise(vrid, &pid, &vrrp_pid),
    }
}

/// The `wan=` line of a gate arguments file.
fn gate_wan(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("wan="))
        .map(str::to_string)
        .filter(|w| !w.is_empty())
}

/// `patronus ha-gate ARGS...`: the WAN gate runtime (`ha_gate_run::main_args`): `ruleset|install|nl-renew|nl-flush` or `key=value...`.
pub fn run_gate(args: Vec<String>) -> anyhow::Result<()> {
    // `early [FILE]`: only the closed egress table, before anything brings the WAN link up (boot apply, bench s14: a member that came
    // back after a kill sent frames with the shared MAC until its gate unit had started). Nothing to do without a gate file.
    if args.first().map(String::as_str) == Some("early") {
        let file = args
            .get(1)
            .map(String::as_str)
            .unwrap_or("/etc/patronus-ha/gate.args");
        return match std::fs::read_to_string(file) {
            Ok(text) => {
                let Some(wan) = gate_wan(&text) else {
                    return Ok(());
                };
                patronus_network::ha_identity::quiet_wan_dad(&wan);
                match patronus_network::ha_gate_run::main_args(
                    ["install-if-missing".to_string(), wan].into_iter(),
                ) {
                    0 => Ok(()),
                    c => Err(anyhow!("ha-gate install exited {c}")),
                }
            }
            Err(_) => Ok(()),
        };
    }
    // `@FILE`: one key=value per line (the unit's arguments, written by the HA v2 applier); the ruleset is installed for its wan= first
    let args = match args.first().and_then(|a| a.strip_prefix('@')) {
        Some(file) => {
            let text = std::fs::read_to_string(file).map_err(|e| anyhow!("{file}: {e}"))?;
            let lines: Vec<String> = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(String::from)
                .collect();
            let wan = lines
                .iter()
                .find_map(|l| l.strip_prefix("wan="))
                .ok_or_else(|| anyhow!("{file}: no wan= line"))?;
            match patronus_network::ha_gate_run::main_args(
                ["install".to_string(), wan.to_string()].into_iter(),
            ) {
                0 => {}
                c => return Err(anyhow!("ha-gate install {wan} exited {c}")),
            }
            lines
        }
        None => args,
    };
    match patronus_network::ha_gate_run::main_args(args.into_iter()) {
        0 => Ok(()),
        c => Err(anyhow!("ha-gate exited {c}")),
    }
}

/// `patronus ha-link @FILE`: the DHCP/WAN lease sync service (own account, no capability).
pub fn run_link(args: Vec<String>) -> anyhow::Result<()> {
    let file = args
        .first()
        .and_then(|a| a.strip_prefix('@'))
        .ok_or_else(|| anyhow!("usage: patronus ha-link @FILE"))?;
    patronus_network::ha_link_run::main_file(file).map_err(|e| anyhow!("ha-link: {e}"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_early_gate_reads_the_wan_line() {
        assert_eq!(
            super::gate_wan("# x\nnode=a\nwan=enp0s1\n").as_deref(),
            Some("enp0s1")
        );
        assert_eq!(super::gate_wan("node=a\n"), None);
        assert_eq!(super::gate_wan("wan=\n"), None);
    }
}
