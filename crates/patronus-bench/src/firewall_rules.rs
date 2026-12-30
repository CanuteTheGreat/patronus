//! Result type only: `report` still reads results written by older builds. The benchmark that
//! wrote them was removed because it printed fixed numbers.

use colored::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRuleResult {
    pub rule_count: u32,
    pub lookup_time_ns: f64,
    pub throughput_impact_percent: f64,
}

impl FirewallRuleResult {
    pub fn print(&self) {
        println!(
            "{}",
            "Firewall Rule Performance Results".bright_cyan().bold()
        );
        println!("{}", "================================".bright_cyan());
        println!("Rule Count:             {}", self.rule_count);
        println!("Avg Lookup Time:        {:.0} ns", self.lookup_time_ns);
        println!(
            "Throughput Impact:      {:.1}%",
            self.throughput_impact_percent
        );
        println!();
    }
}
