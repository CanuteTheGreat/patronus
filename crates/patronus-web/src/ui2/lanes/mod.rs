//! One file per lane B..F. This file is lane A's and never changes when a lane lands.
use crate::state::AppState;
use crate::ui2::assets::Asset;
use axum::Router;

mod b_firewall;
mod c_network;
mod d_vpn;
mod e_devices_traffic;
mod f_system;

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(b_firewall::routes())
        .merge(c_network::routes())
        .merge(d_vpn::routes())
        .merge(e_devices_traffic::routes())
        .merge(f_system::routes())
}

pub fn assets() -> Vec<&'static Asset> {
    [
        b_firewall::ASSETS,
        c_network::ASSETS,
        d_vpn::ASSETS,
        e_devices_traffic::ASSETS,
        f_system::ASSETS,
    ]
    .into_iter()
    .flat_map(|a| a.iter())
    .collect()
}
