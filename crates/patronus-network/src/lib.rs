//! Patronus Network Management
//!
//! Provides abstractions for managing network interfaces, routing, and related networking tasks.

use patronus_core::{types::Interface, Result};

pub use ipnetwork;

#[cfg(feature = "certs")]
pub mod acme;
#[cfg(feature = "certs")]
pub mod acme_dns;
#[cfg(feature = "certs")]
pub mod acme_http;
pub mod activity;
pub mod apdev;
pub mod apnames;
pub mod applyd;
pub mod apsurvey;
pub mod apwifi;
pub mod autoupdate;
#[cfg(feature = "ha")]
pub mod autoupdate_ha;
pub mod bond;
pub mod bootguard;
pub mod bridge;
#[cfg(feature = "certs")]
pub mod cert_apply;
#[cfg(feature = "certs")]
pub mod certmgr;
pub mod dhcp_client;
pub mod diag;
pub mod dirmodes;
pub mod general;
pub mod health;
pub mod interfaces;
pub mod interfaces_admin;
pub mod kernel_repair;
pub mod lan;
pub mod lan_ops;
pub mod linkstate;
pub mod netconf;
pub mod nic_names;
pub mod offload;
pub mod overlay;
pub mod relay;
pub mod routes;
pub mod routes_ops;
pub mod services;
pub mod setup_check;
pub mod supervise;
pub mod sysauth;
pub mod sysctl;
pub mod sysops;
pub mod system_dhcpcd;
pub mod update_channel;
pub mod update_view;
pub mod uplink_probe;
pub mod vpn;

#[cfg(feature = "vlan")]
pub mod vlan;

#[cfg(feature = "pppoe")]
pub mod pppoe;

/// Service name of the per-link pppd instances (also when PPPoE support is
/// compiled out, so stale instances can still be stopped).
pub const PPPOE_SERVICE: &str = "patronus-pppoe";

/// Which optional lane C features this build has (USE flags).
pub fn interface_features() -> serde_json::Value {
    serde_json::json!({
        "vlan": cfg!(feature = "vlan"),
        "pppoe": cfg!(feature = "pppoe"),
        "dhcp_client": dhcp_client::Client::preferred().as_str(),
    })
}

#[cfg(feature = "wireguard")]
pub mod wireguard;

#[cfg(feature = "dhcp")]
pub mod dhcp;

#[cfg(feature = "dhcp")]
pub mod dhcp_options;

#[cfg(feature = "dhcp")]
pub mod dhcp6;

#[cfg(feature = "dhcp")]
pub mod ra;

#[cfg(feature = "openvpn")]
pub mod openvpn;
#[cfg(feature = "openvpn")]
pub mod openvpn_server;

#[cfg(feature = "ipsec")]
pub mod ipsec;
#[cfg(feature = "ipsec")]
pub mod ipsec_rw;

#[cfg(feature = "dns")]
pub mod dns;
#[cfg(feature = "dns")]
pub mod dnsfilter;

#[cfg(feature = "dns")]
pub mod ddns;
#[cfg(all(feature = "dns", feature = "segmentation"))]
pub mod dnspolicy;
#[cfg(all(feature = "dns", feature = "segmentation"))]
pub mod seg_dns;

#[cfg(feature = "ntp")]
pub mod ntp;
pub mod ssh;
pub use ssh::SshApplier;

#[cfg(feature = "qos")]
pub mod shaping;

#[cfg(feature = "ha")]
pub mod ha;
#[cfg(feature = "ha")]
pub mod ha_awake;
#[cfg(feature = "ha")]
pub mod ha_calibrate;
#[cfg(feature = "ha")]
pub mod ha_dhcp_sync;
#[cfg(feature = "ha")]
pub mod ha_fence;
#[cfg(feature = "ha")]
pub mod ha_gate;
#[cfg(feature = "ha")]
pub mod ha_gate_nl;
#[cfg(feature = "ha")]
pub mod ha_gate_run;
#[cfg(all(feature = "ha", test))]
mod ha_gate_sim;
#[cfg(feature = "ha")]
pub mod ha_identity;
#[cfg(feature = "ha")]
pub mod ha_link;
#[cfg(feature = "ha")]
pub mod ha_link_run;
#[cfg(feature = "ha")]
pub mod ha_maint;
#[cfg(feature = "ha")]
pub mod ha_ndisc;
#[cfg(feature = "ha")]
pub mod ha_reclaim;
pub mod ha_standby;
#[cfg(feature = "ha")]
pub mod ha_sync;
#[cfg(feature = "ha")]
pub mod ha_v1_leftovers;
#[cfg(feature = "ha")]
pub mod ha_v2;
#[cfg(feature = "ha")]
pub mod ha_wan;
#[cfg(feature = "ha")]
pub mod ha_wanwatch;

pub mod cron;
pub mod svc;
pub mod v6follow;
pub mod wol;

#[cfg(feature = "sdwan-edge")]
pub mod edge;

#[cfg(feature = "syslog")]
pub mod syslog;

#[cfg(feature = "netflow")]
pub mod netflow;

#[cfg(feature = "igmp")]
pub mod igmp;
#[cfg(feature = "kea-ddns")]
pub mod keaddns;
#[cfg(feature = "mdns")]
pub mod mdns;
#[cfg(feature = "udp-relay")]
pub mod udprelay;

#[cfg(feature = "nat64")]
pub mod nat64;

#[cfg(feature = "guest")]
pub mod guest;
#[cfg(feature = "l2tp")]
pub mod l2tp;
pub mod packages;
#[cfg(feature = "plugins")]
pub mod plugin_settings;
#[cfg(feature = "plugins")]
pub mod plugins;
#[cfg(feature = "web-proxy")]
pub mod proxy;
pub mod radio;
#[cfg(feature = "reverse-proxy")]
pub mod revproxy;
#[cfg(feature = "segmentation")]
pub mod seg;
#[cfg(feature = "segmentation")]
pub mod seg_ops;
#[cfg(feature = "upnp")]
pub mod upnp;
#[cfg(feature = "vrf")]
pub mod vrf;
#[cfg(feature = "wifi-client")]
pub mod wifi_client;
#[cfg(feature = "wifi-ap")]
pub mod wifichan;
#[cfg(feature = "wifi-ap")]
pub mod wireless;

#[cfg(feature = "intrusion-detection")]
pub mod ids;
#[cfg(feature = "intrusion-detection")]
pub mod ids_alerts;
#[cfg(feature = "intrusion-detection")]
pub mod ids_sets;

#[cfg(feature = "dynamic-routing")]
pub mod frr;

pub use interfaces::{InterfaceManager, InterfacesApplier};
pub use routes::RoutesApplier;
pub use sysctl::SysctlApplier;

#[cfg(feature = "wireguard")]
pub use wireguard::WireGuardApplier;

#[cfg(feature = "dhcp")]
pub use dhcp::DhcpApplier;

#[cfg(feature = "openvpn")]
pub use openvpn::OpenVpnManager;

#[cfg(feature = "ipsec")]
pub use ipsec::IpsecApplier;

/// Which VPNs this build has (USE=wireguard / USE=ipsec).
pub fn vpn_features() -> serde_json::Value {
    serde_json::json!({
        "wireguard": cfg!(feature = "wireguard"),
        "ipsec": cfg!(feature = "ipsec"),
    })
}

/// The lane F appliers compiled into this build (WireGuard in the
/// interfaces phase, IPsec in the services phase).
// cfg-gated pushes: vec![] cannot express them
#[allow(clippy::vec_init_then_push)]
pub fn vpn_appliers() -> Vec<std::sync::Arc<dyn patronus_config::Applier>> {
    #[allow(unused_mut)]
    let mut v: Vec<std::sync::Arc<dyn patronus_config::Applier>> = Vec::new();
    #[cfg(feature = "wireguard")]
    v.push(std::sync::Arc::new(wireguard::WireGuardApplier::default()));
    #[cfg(feature = "ipsec")]
    v.push(std::sync::Arc::new(ipsec::IpsecApplier::default()));
    // HA passive standby: VPNs idle while `ha.standby = passive` (crate::ha_standby)
    ha_standby::hold_all(v, &lan::LanEnv::system().services)
}

#[cfg(feature = "dns")]
pub use ddns::DdnsApplier;
#[cfg(feature = "dns")]
pub use dns::DnsApplier;

#[cfg(feature = "ntp")]
pub use ntp::NtpApplier;

/// Get all network interfaces on the system
pub async fn list_interfaces() -> Result<Vec<Interface>> {
    let manager = InterfaceManager::new().await?;
    manager.list().await
}
