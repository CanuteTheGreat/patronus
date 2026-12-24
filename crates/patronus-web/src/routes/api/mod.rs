//! REST API endpoints
//!
//! All API endpoints return JSON responses.

pub mod activity;
pub mod apikeys;
pub mod authservers;
pub mod backup_targets;
#[cfg(feature = "certs")]
pub mod certs;
/// Builds without the certificate manager (the 16 MiB NOR router image): the page says so, nothing else is served.
#[cfg(not(feature = "certs"))]
pub mod certs {
    use crate::state::AppState;
    use axum::{routing::get, Router};

    pub fn pages() -> Router<AppState> {
        Router::new().route(
            "/certificates",
            get(|| async {
                crate::routes::pages::not_in_build(
                    axum::http::StatusCode::NOT_IMPLEMENTED,
                    "Certificates",
                    "Certificates (own CAs and ACME / Let's Encrypt)",
                    "",
                    "certs",
                )
            }),
        )
    }

    pub fn router() -> Router<AppState> {
        Router::new()
    }
}
pub mod dashboard;
pub mod device;
pub mod firewall;
pub mod generations;
pub mod groups;
pub mod ha;
#[cfg(feature = "intrusion-detection")]
pub mod ids;
pub mod insight_history;
pub mod insights;
pub mod interfaces;
#[cfg(feature = "ipsec")]
pub mod ipsec_rw;
pub mod lan;
pub mod logs;
pub mod network;
pub mod packages;
pub mod qos;
pub mod routing;
#[cfg(all(feature = "dns", feature = "segmentation"))]
pub mod seg_dns;
#[cfg(feature = "segmentation")]
pub mod seg_time;
pub mod segmentation;
pub mod settings;
pub mod setup;
pub mod staged;
pub mod states;
pub mod status;
pub mod svc;
pub mod system;
pub mod telemetry;
pub mod update_policy;
pub mod vpn;
pub mod wifi;
pub mod wifi_uplink;
