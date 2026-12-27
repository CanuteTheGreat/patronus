//! `patronus ha-identity`: the hand-started pieces of the HA v2 LAN identity (design-v2.md). Not called by anything unless
//! `ha.v2` is on.
use anyhow::anyhow;
use clap::Subcommand;
use patronus_network::ha_identity as id;

#[derive(Subcommand)]
pub enum HaIdentityCommands {
    /// Render keepalived.conf of a member to stdout
    Render {
        #[arg(long)]
        base: String,
        #[arg(long)]
        vrid: u8,
        #[arg(long, default_value_t = 100)]
        priority: u8,
        #[arg(long, default_value_t = 150)]
        advert_ms: u32,
        /// gateway address with prefix, repeatable (v4 and v6 mixed; fe80::1 is always added)
        #[arg(long = "vip")]
        vips: Vec<String>,
        /// this member's own v4 address and the peer's (unicast VRRP)
        #[arg(long)]
        unicast_src: Option<std::net::Ipv4Addr>,
        #[arg(long)]
        unicast_peer: Option<std::net::Ipv4Addr>,
        #[arg(long, default_value = "member")]
        router_id: String,
        #[arg(long)]
        no_preempt: bool,
        /// path of the notify script keepalived runs (see `notify-script`)
        #[arg(long, default_value = "/usr/libexec/patronus/ha-v2-notify")]
        notify_script: String,
    },
    /// The notify script of a member to stdout
    NotifyScript {
        #[arg(long)]
        vrid: u8,
    },
    /// sysctls, egress filter and the (closed) guard; run before keepalived starts
    Prepare {
        #[arg(long)]
        base: String,
        #[arg(long)]
        vrid: u8,
    },
    /// unsolicited neighbour advertisement with the router flag set for the shared address
    Announce {
        dev: String,
        target: std::net::Ipv6Addr,
        #[arg(long, default_value_t = 2)]
        repeat: u32,
    },
    /// remove the virtual interfaces when keepalived dies alone; never returns
    Supervise {
        #[arg(long)]
        vrid: u8,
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
        HaIdentityCommands::NotifyScript { vrid } => {
            let p = id::Params {
                base_dev: String::new(),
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
        HaIdentityCommands::Supervise { vrid } => id::supervise(vrid),
    }
}
