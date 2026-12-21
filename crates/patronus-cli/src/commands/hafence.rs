//! `patronus ha-fence`: the HA WAN self-fencing controller (docs/HA-HOUSE-ROUTER.md).

use anyhow::{anyhow, Context};
use clap::Subcommand;
use patronus_network::{ha_fence, ha_fence_ctl};

#[derive(Subcommand, Debug)]
pub enum HaFenceCommands {
    /// Run the controller (service): egress gates, resume watchdog, peer sync, WAN/service control
    Run {
        #[arg(long, default_value = ha_fence_ctl::CONF_FILE)]
        conf: String,
    },
    /// This member's persisted fence phase and generation
    Status,
    /// Print the keepalived notify script (WAN down first)
    NotifyScript,
}

pub fn run(action: HaFenceCommands) -> anyhow::Result<()> {
    match action {
        HaFenceCommands::Run { conf } => {
            let text = std::fs::read_to_string(&conf).with_context(|| format!("read {conf}"))?;
            let c = ha_fence_ctl::Conf::parse(&text).map_err(|e| anyhow!("{conf}: {e}"))?;
            ha_fence_ctl::run(c).map_err(|e| anyhow!(e))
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
