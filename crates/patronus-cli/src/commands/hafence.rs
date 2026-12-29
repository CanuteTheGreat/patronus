//! `patronus ha-fence`: the HA WAN self-fencing controller (docs/HA-HOUSE-ROUTER.md).

use anyhow::{anyhow, Context};
use clap::Subcommand;
use patronus_network::{ha_fence, ha_fence_ctl};

#[derive(Subcommand, Debug)]
pub enum HaFenceCommands {
    /// Run the controller (service): egress gates, resume watchdog, peer sync, WAN/service control
    Run {
        /// Configuration file of the controller
        #[arg(long, default_value = ha_fence_ctl::CONF_FILE)]
        conf: String,
    },
    /// This member's persisted fence phase and generation
    Status,
    /// Print the keepalived notify script (WAN down first)
    NotifyScript,
    /// Tell the LAN this member is not a router: a neighbour advertisement (router flag clear) and a Router Lifetime 0 router
    /// advertisement from every own link-local address of the LAN port, at once and repeated for 30 s (`--once`: only once).
    /// `--shared` is for a pair that is being taken apart (HA disabled, rollback). Used by the stop hooks and the rollback script.
    WithdrawRa {
        /// the LAN device
        #[arg(long)]
        dev: String,
        /// withdraw ONLY the shared virtual router address (fe80::200:5eff:fe00:2XX), not the member's own: for a pair that is being
        /// taken apart. Sent 3 times, 1 s apart.
        #[arg(long)]
        shared: bool,
        /// send once and return instead of repeating for 30 s
        #[arg(long)]
        once: bool,
    },
    /// Independent WAN-quiet probe for the `quiet_probe` hook: listen only, exit 0 when the shared MAC is silent
    WanQuiet {
        /// the WAN device of this member
        #[arg(long)]
        dev: String,
        /// the shared WAN MAC
        #[arg(long)]
        mac: String,
        /// listening window; must exceed the longest gap between the upstream router's advertisements
        #[arg(long, default_value_t = patronus_network::ha_wan_quiet::DEFAULT_WINDOW_MS)]
        window_ms: u64,
    },
}

pub fn run(action: HaFenceCommands) -> anyhow::Result<()> {
    match action {
        HaFenceCommands::Run { conf } => {
            let text = std::fs::read_to_string(&conf).with_context(|| format!("read {conf}"))?;
            let c = ha_fence_ctl::Conf::parse(&text).map_err(|e| anyhow!("{conf}: {e}"))?;
            ha_fence_ctl::run(c).map_err(|e| anyhow!(e))
        }
        HaFenceCommands::WanQuiet {
            dev,
            mac,
            window_ms,
        } => {
            let t = patronus_network::ha_wan_quiet::run(&dev, &mac, window_ms)
                .map_err(|e| anyhow!("wan not quiet: {e}"))?;
            println!("quiet: {} foreign frames, 0 from the shared MAC", t.foreign);
            Ok(())
        }
        HaFenceCommands::WithdrawRa { dev, shared, once } => {
            let n = if shared {
                let n = patronus_network::ha_ndisc::withdraw_shared_once(&dev);
                if !once {
                    patronus_network::ha_ndisc::withdraw_shared_blocking(&dev);
                }
                n
            } else {
                let n = patronus_network::ha_ndisc::withdraw_once(&dev);
                if !once {
                    patronus_network::ha_ndisc::withdraw_repeated_blocking(&dev);
                }
                n
            };
            println!("withdrawn: {n} link-local address(es) on {dev}");
            Ok(())
        }
        HaFenceCommands::NotifyScript => {
            print!("{}", patronus_network::ha::render_notify());
            Ok(())
        }
        HaFenceCommands::Status => {
            let t = std::fs::read_to_string(ha_fence::FENCE_FILE).unwrap_or_default();
            print!("{}", ha_fence::State::parse(&t).render());
            Ok(())
        }
    }
}
