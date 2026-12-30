//! CPU and memory usage monitoring

use anyhow::Result;
use colored::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceResult {
    pub duration_secs: u64,
    pub cpu_mean_percent: f64,
    pub cpu_max_percent: f64,
    pub memory_mean_mb: f64,
    pub memory_max_mb: f64,
    pub context_switches: u64,
}

impl ResourceResult {
    pub fn print(&self) {
        println!("{}", "Resource Usage Results".bright_cyan().bold());
        println!("{}", "=====================".bright_cyan());
        println!("CPU Usage:");
        println!("  Mean:                 {:.1}%", self.cpu_mean_percent);
        println!("  Peak:                 {:.1}%", self.cpu_max_percent);
        println!();
        println!("Memory Usage:");
        println!("  Mean:                 {:.1} MB", self.memory_mean_mb);
        println!("  Peak:                 {:.1} MB", self.memory_max_mb);
        println!();
        println!("Context Switches:       {}", self.context_switches);
        println!();
    }
}

pub struct ResourceBench {
    duration_secs: u64,
    interval_secs: u64,
}

fn cpu_times() -> Option<(u64, u64)> {
    let s = std::fs::read_to_string("/proc/stat").ok()?;
    let line = s.lines().next()?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    if v.len() < 5 {
        return None;
    }
    let total: u64 = v.iter().take(8).sum();
    let idle = v[3] + v[4];
    Some((total, idle))
}

fn ctxt() -> u64 {
    std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("ctxt ").and_then(|n| n.trim().parse().ok()))
        })
        .unwrap_or(0)
}

fn mem_used_mb() -> Option<f64> {
    let s = std::fs::read_to_string("/proc/meminfo").ok()?;
    let get = |k: &str| -> Option<f64> {
        s.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|r| r.split_whitespace().next())
            .and_then(|n| n.parse::<f64>().ok())
    };
    Some((get("MemTotal:")? - get("MemAvailable:")?) / 1024.0)
}

impl ResourceBench {
    pub fn new(duration_secs: u64, interval_secs: u64) -> Self {
        Self {
            duration_secs,
            interval_secs,
        }
    }

    /// Measured: whole-machine CPU use (/proc/stat), memory in use (/proc/meminfo) and context
    /// switches, sampled every `interval` seconds for `duration` seconds.
    pub async fn run(&self) -> Result<ResourceResult> {
        anyhow::ensure!(self.interval_secs > 0, "--interval must be at least 1");
        anyhow::ensure!(
            self.duration_secs >= self.interval_secs,
            "--duration must be at least --interval"
        );
        let (mut t0, mut i0) = cpu_times()
            .ok_or_else(|| anyhow::anyhow!("cannot read /proc/stat (this needs Linux)"))?;
        let c0 = ctxt();
        let (mut cpu, mut mem) = (Vec::new(), Vec::new());
        let n = self.duration_secs / self.interval_secs;
        for _ in 0..n {
            tokio::time::sleep(std::time::Duration::from_secs(self.interval_secs)).await;
            if let Some((t1, i1)) = cpu_times() {
                let (dt, di) = (t1.saturating_sub(t0), i1.saturating_sub(i0));
                if dt > 0 {
                    cpu.push(100.0 * (dt - di.min(dt)) as f64 / dt as f64);
                }
                t0 = t1;
                i0 = i1;
            }
            if let Some(m) = mem_used_mb() {
                mem.push(m);
            }
        }
        anyhow::ensure!(
            !cpu.is_empty() && !mem.is_empty(),
            "no samples could be read"
        );
        let mean = |v: &Vec<f64>| v.iter().sum::<f64>() / v.len() as f64;
        let max = |v: &Vec<f64>| v.iter().cloned().fold(0.0, f64::max);
        Ok(ResourceResult {
            duration_secs: self.duration_secs,
            cpu_mean_percent: mean(&cpu),
            cpu_max_percent: max(&cpu),
            memory_mean_mb: mean(&mem),
            memory_max_mb: max(&mem),
            context_switches: ctxt().saturating_sub(c0),
        })
    }
}
