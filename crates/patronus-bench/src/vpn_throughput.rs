//! Result type only: `report` still reads results written by older builds. The benchmark that
//! wrote them was removed because it printed fixed numbers.

use colored::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnResult {
    pub vpn_type: String,
    pub throughput_mbps: f64,
    pub latency_overhead_us: f64,
    pub cpu_overhead_percent: f64,
}

impl VpnResult {
    pub fn print(&self) {
        println!(
            "{}",
            format!("{} VPN Performance Results", self.vpn_type.to_uppercase())
                .bright_cyan()
                .bold()
        );
        println!("{}", "==============================".bright_cyan());
        println!("Throughput:             {:.2} Mbps", self.throughput_mbps);
        println!("Latency Overhead:       {:.1} μs", self.latency_overhead_us);
        println!("CPU Overhead:           {:.1}%", self.cpu_overhead_percent);
        println!();
    }
}
