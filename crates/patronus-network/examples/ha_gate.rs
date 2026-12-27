//! Hand-started HA gate for the netns tests (ci/ha-gate). Not part of any Patronus binary:
//! `cargo build -p patronus-network --features ha --example ha_gate`.
fn main() {
    std::process::exit(patronus_network::ha_gate_run::main_args(
        std::env::args().skip(1),
    ));
}
