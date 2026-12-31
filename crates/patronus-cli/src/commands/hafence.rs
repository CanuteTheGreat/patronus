//! `patronus ha-fence`: what is left of the v1 WAN self-fencing controller. The controller itself and the quiet probe are removed
//! (HA v2 runs the WAN gate; an old pair is switched off, updated and paired again, nothing is converted); their names still parse so that an old
//! script gets a message that says what to do, not a usage error.

use anyhow::anyhow;
use clap::Subcommand;
use patronus_network::ha_fence;

#[derive(Subcommand, Debug)]
pub enum HaFenceCommands {
    /// Removed: the v1 controller; HA v2 runs the WAN gate
    Run {
        /// Configuration file of the removed controller
        #[arg(long, default_value = "/etc/patronus/ha-fence.conf")]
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
    /// Removed: the v1 quiet probe
    WanQuiet {
        /// the WAN device of this member
        #[arg(long)]
        dev: String,
        /// the shared WAN MAC
        #[arg(long)]
        mac: String,
        /// listening window; must exceed the longest gap between the upstream router's advertisements
        #[arg(long, default_value_t = 1500)]
        window_ms: u64,
    },
}

pub fn run(action: HaFenceCommands) -> anyhow::Result<()> {
    match action {
        HaFenceCommands::Run { conf: _ } | HaFenceCommands::WanQuiet { .. } => Err(anyhow!(
            "the v1 fence controller is removed in this version: HA v2 runs the WAN gate. An old pair is switched off, both routers are updated and the pair is made again (docs/HA-MAINTENANCE.md)"
        )),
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
