//! Result type only: `report` still reads results written by older builds. The benchmark that
//! wrote them was removed because it printed fixed numbers.

use colored::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NatResult {
    pub max_concurrent_sessions: usize,
    pub new_sessions_per_second: f64,
    pub throughput_mbps: f64,
}

impl NatResult {
    pub fn print(&self) {
        println!("{}", "NAT Performance Results".bright_cyan().bold());
        println!("{}", "======================".bright_cyan());
        println!(
            "Max Concurrent Sessions:    {}",
            self.max_concurrent_sessions.to_string().bright_green()
        );
        println!(
            "New Sessions/sec:           {:.0}",
            self.new_sessions_per_second
        );
        println!(
            "Throughput:                 {:.2} Mbps",
            self.throughput_mbps
        );
        println!();
    }
}
