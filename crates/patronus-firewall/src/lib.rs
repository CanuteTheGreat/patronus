//! Patronus Firewall Management
//!
//! Provides abstractions for managing firewall rules using nftables.

use patronus_core::{Error, Result};
use std::process::Command;

pub mod aliases;
pub mod applier;
pub mod asn;
pub mod expiry;
pub mod feed_admin;
pub mod feeds;
pub mod fqdn;
pub mod ha_rules;
pub mod hardening;
pub mod hit_store;
pub mod hits;
pub mod ifgroups;
pub mod ipv6;
pub mod list_admin;
pub mod nftables;
pub mod rule_admin;
pub mod rules;
pub mod schedule;
pub mod seg_rules;
pub mod seg_time;
pub mod svc_rules;
pub mod trace;
pub mod vpn_rules;
pub mod wanguard;

#[cfg(feature = "geoip")]
pub mod geoip;

pub use aliases::Alias;
pub use applier::{FirewallApplier, OutboundNatMode};
pub use rules::RuleManager;
pub use schedule::Schedule;

#[cfg(feature = "geoip")]
pub use geoip::{GeoIpBackend, GeoIpManager};

/// Check if nftables is available on the system
pub fn check_nftables_available() -> Result<bool> {
    let output = Command::new("nft")
        .arg("--version")
        .output()
        .map_err(|e| Error::Firewall(format!("Failed to check nftables: {}", e)))?;

    Ok(output.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_nftables() {
        // This test will only pass on systems with nftables installed
        let _ = check_nftables_available();
    }
}
