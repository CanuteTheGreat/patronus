//! `patronus metrics`: what the kernel counts on this machine's network interfaces, read from
//! /proc/net/dev and /sys/class/net. Nothing here is invented: an interface that does not exist
//! is not listed, and a counter that cannot be read stops the command with an error.

use crate::areas::metrics::MetricsCommands;
use anyhow::{bail, Context};
use comfy_table::{presets::UTF8_FULL, Table};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errs: u64,
    pub rx_drop: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errs: u64,
    pub tx_drop: u64,
}

/// Parse the text of /proc/net/dev (kept apart from the file read so tests can feed text).
pub fn parse_net_dev(text: &str) -> BTreeMap<String, Counters> {
    let mut out = BTreeMap::new();
    for line in text.lines().skip(2) {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let v: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|x| x.parse().ok())
            .collect();
        if v.len() < 16 {
            continue;
        }
        out.insert(
            name.trim().to_string(),
            Counters {
                rx_bytes: v[0],
                rx_packets: v[1],
                rx_errs: v[2],
                rx_drop: v[3],
                tx_bytes: v[8],
                tx_packets: v[9],
                tx_errs: v[10],
                tx_drop: v[11],
            },
        );
    }
    out
}

fn read_counters() -> anyhow::Result<BTreeMap<String, Counters>> {
    let text = std::fs::read_to_string("/proc/net/dev")
        .context("cannot read /proc/net/dev (this command needs Linux)")?;
    let mut m = parse_net_dev(&text);
    m.remove("lo");
    if m.is_empty() {
        bail!("no network interface found besides lo");
    }
    Ok(m)
}

fn sys(name: &str, file: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/{file}"))
        .ok()
        .map(|s| s.trim().to_string())
}

fn mb(b: u64) -> String {
    format!("{:.1}", b as f64 / 1_000_000.0)
}

pub fn rate_text(bytes_per_s: f64) -> String {
    let bits = bytes_per_s * 8.0;
    if bits >= 1e9 {
        format!("{:.2} Gbit/s", bits / 1e9)
    } else if bits >= 1e6 {
        format!("{:.2} Mbit/s", bits / 1e6)
    } else {
        format!("{:.1} kbit/s", bits / 1e3)
    }
}

pub async fn handle_metrics_command(
    action: MetricsCommands,
    _config_path: PathBuf,
) -> anyhow::Result<()> {
    match action {
        MetricsCommands::Traffic => {
            let c = read_counters()?;
            let mut t = Table::new();
            t.load_preset(UTF8_FULL);
            t.set_header(vec![
                "Interface",
                "RX (MB)",
                "TX (MB)",
                "RX packets",
                "TX packets",
            ]);
            for (n, v) in &c {
                t.add_row(vec![
                    n.clone(),
                    mb(v.rx_bytes),
                    mb(v.tx_bytes),
                    v.rx_packets.to_string(),
                    v.tx_packets.to_string(),
                ]);
            }
            println!("Traffic since boot (kernel counters)\n{t}");
        }
        MetricsCommands::Health => {
            let c = read_counters()?;
            let mut t = Table::new();
            t.load_preset(UTF8_FULL);
            t.set_header(vec![
                "Interface",
                "State",
                "Cable",
                "Speed",
                "MTU",
                "Errors",
                "Dropped",
            ]);
            for (n, v) in &c {
                let speed = sys(n, "speed")
                    .and_then(|s| s.parse::<i64>().ok())
                    .filter(|s| *s > 0)
                    .map(|s| format!("{s} Mbit/s"))
                    .unwrap_or_else(|| "-".into());
                t.add_row(vec![
                    n.clone(),
                    sys(n, "operstate").unwrap_or_else(|| "unknown".into()),
                    match sys(n, "carrier").as_deref() {
                        Some("1") => "yes",
                        Some("0") => "no",
                        _ => "-",
                    }
                    .into(),
                    speed,
                    sys(n, "mtu").unwrap_or_else(|| "-".into()),
                    (v.rx_errs + v.tx_errs).to_string(),
                    (v.rx_drop + v.tx_drop).to_string(),
                ]);
            }
            println!("Link health (kernel state and error counters)\n{t}");
        }
        MetricsCommands::Bandwidth => {
            let a = read_counters()?;
            let secs = 2.0;
            tokio::time::sleep(std::time::Duration::from_secs_f64(secs)).await;
            let b = read_counters()?;
            let mut t = Table::new();
            t.load_preset(UTF8_FULL);
            t.set_header(vec!["Interface", "Receiving", "Sending"]);
            for (n, v1) in &b {
                let Some(v0) = a.get(n) else { continue };
                t.add_row(vec![
                    n.clone(),
                    rate_text(v1.rx_bytes.saturating_sub(v0.rx_bytes) as f64 / secs),
                    rate_text(v1.tx_bytes.saturating_sub(v0.tx_bytes) as f64 / secs),
                ]);
            }
            println!("Bandwidth now (average of {secs} seconds)\n{t}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_dev() {
        let text = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 100 2 0 0 0 0 0 0 100 2 0 0 0 0 0 0\n  eth0: 5000000 40 1 2 0 0 0 0 3000000 30 3 4 0 0 0 0\n";
        let m = parse_net_dev(text);
        assert_eq!(m["eth0"].rx_bytes, 5_000_000);
        assert_eq!(m["eth0"].tx_packets, 30);
        assert_eq!(m["eth0"].rx_errs + m["eth0"].tx_errs, 4);
        assert_eq!(rate_text(125_000.0), "1.00 Mbit/s");
    }
}
