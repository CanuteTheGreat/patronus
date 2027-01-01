//! Command handlers for the Patronus CLI

pub mod api_key;
pub mod apply;
pub mod applyd;
#[cfg(feature = "wifi-ap")]
pub mod apwifi;
pub mod autoupdate;
#[cfg(any(feature = "web", feature = "web-multicall"))]
pub mod backup;
pub mod bgp;
pub mod captiveportal;
#[cfg(feature = "certs")]
pub mod cert;
#[cfg(feature = "certs")]
pub mod certapply;
pub mod config_merge;
pub mod cron;
pub mod daemon;
#[cfg(feature = "dns-server")]
pub mod ddns;
pub mod deploy;
pub mod device;
#[cfg(feature = "dhcp-server")]
pub mod dhcp;
#[cfg(feature = "dns-server")]
pub mod dns;
pub mod doctor;
pub mod edge;
pub mod firewall;
pub mod firmware;
pub mod firstboot;
pub mod fwfeeds;
pub mod fwlists;
pub mod fwrules;
pub mod generations;
#[cfg(feature = "gitops")]
pub mod gitops;
#[cfg(feature = "guest")]
pub mod guest;
#[cfg(feature = "ha")]
pub mod hafence;
#[cfg(feature = "ha")]
pub mod haidentity;
#[cfg(all(feature = "ha", feature = "web"))]
pub mod hasync;
pub mod host;
#[cfg(feature = "uci-import")]
pub mod import_uci;
#[cfg(feature = "uci-import")]
pub mod import_xml;
pub mod init;
pub mod interface;
pub mod ipdb;
#[cfg(all(feature = "vpn-ipsec", any(feature = "web", feature = "web-multicall")))]
pub mod ipsec;
pub mod keaddns;
#[cfg(feature = "wifi-ap")]
pub mod l2nudge;
pub mod lanops;
pub mod metrics;
#[cfg(all(
    test,
    feature = "dns-server",
    feature = "ntp-server",
    feature = "qos",
    feature = "certs"
))]
mod names_tests;
pub mod netout;
pub mod nic_identity;
#[cfg(feature = "ntp-server")]
pub mod ntp;
pub mod offload;
#[cfg(any(feature = "web", feature = "web-multicall"))]
pub mod opsweb;
pub mod output;
#[cfg(all(feature = "plugins", any(feature = "web", feature = "web-multicall")))]
pub mod packages;
#[cfg(feature = "plugins")]
pub mod plugin;
#[cfg(all(feature = "plugins", any(feature = "web", feature = "web-multicall")))]
pub mod pluginctl;
pub mod policy;
#[cfg(feature = "qos")]
pub mod qos;
pub mod relay;
pub mod removed;
pub mod routing;
pub mod secret;
#[cfg(feature = "segmentation")]
pub mod segmentation;
pub mod service;
pub mod site;
pub mod status;
#[cfg(any(feature = "web", feature = "web-multicall"))]
pub mod system;
pub mod tunnel;
pub mod udprelay;
pub mod update;
pub mod update_settings;
pub mod users;
pub mod validate;
#[cfg(feature = "vpn-wireguard")]
pub mod vpn;
pub mod web;
pub mod web_settings;
#[cfg(any(feature = "web", feature = "web-multicall"))]
pub mod websys;
#[cfg(feature = "wifi-ap")]
pub mod wifi;
pub mod ztp;
