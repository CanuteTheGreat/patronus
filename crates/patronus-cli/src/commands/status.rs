//! `patronus status`: what is actually running on this box.
//!
//! It used to read a legacy YAML file that no installed router has and print "Running", "Active" and "Enabled" without
//! looking at anything. Now every line is a live fact: the services' init state, the loaded nftables table and the
//! config store. The exit code is 1 when a core service is not running, so scripts can rely on it.

use colored::Colorize;
use patronus_core::{ServiceManager, ServiceState};
use std::path::PathBuf;
use std::process::Command;

/// Services whose absence means the router is not doing its job.
const CORE: [&str; 2] = ["patronus-web", "patronus-applyd"];
/// Shown for information; not every tier or role has them.
const OTHER: [&str; 6] = [
    "patronus-firewall",
    "dnsmasq",
    "sshd",
    "chronyd",
    "rustinion",
    "patronus-rustinion",
];

fn state_label(s: &ServiceState) -> (String, bool) {
    match s {
        ServiceState::Running => ("running".green().to_string(), true),
        ServiceState::Stopped => ("stopped".yellow().to_string(), false),
        ServiceState::Failed => ("FAILED".red().to_string(), false),
        ServiceState::Unknown => ("not installed / unknown".dimmed().to_string(), false),
    }
}

fn nft_table_loaded() -> Option<bool> {
    let out = Command::new("nft").args(["list", "tables"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).contains("inet patronus"))
}

pub async fn handle_status(detailed: bool, db: Option<PathBuf>) -> anyhow::Result<()> {
    println!();
    println!("{}", "━".repeat(60).bright_blue());
    println!("{}  Patronus status", " ".repeat(20));
    println!("{}", "━".repeat(60).bright_blue());
    println!();

    let host = std::fs::read_to_string("/etc/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    println!("  {:<20} {}", "Host:".bold(), host);
    let build = patronus_core::buildinfo::current();
    println!("  {:<20} {}", "Version:".bold(), build.version);
    println!("  {:<20} {}", "Channel:".bold(), build.channel);
    println!("  {:<20} {}", "Built:".bold(), build.built_pacific());
    println!("  {:<20} {}", "Commit:".bold(), build.commit_short());

    let sm = ServiceManager::new();
    let mut core_down = Vec::new();
    println!();
    println!("{}", "Services:".bright_blue().bold());
    for name in CORE {
        let st = sm.status(name).unwrap_or(ServiceState::Unknown);
        let (label, up) = state_label(&st);
        if !up {
            core_down.push(name);
        }
        println!("  {:<22} {}", name, label);
    }
    if detailed {
        for name in OTHER {
            let st = sm.status(name).unwrap_or(ServiceState::Unknown);
            if st != ServiceState::Unknown {
                println!("  {:<22} {}", name, state_label(&st).0);
            }
        }
    }

    println!();
    match nft_table_loaded() {
        Some(true) => println!("  {:<22} {}", "Firewall table:", "loaded".green()),
        Some(false) => {
            core_down.push("nftables table inet patronus");
            println!("  {:<22} {}", "Firewall table:", "NOT loaded".red());
        }
        None => println!(
            "  {:<22} {}",
            "Firewall table:",
            "cannot read (run as root)".yellow()
        ),
    }
    let dbp = db
        .or_else(|| std::env::var_os("PATRONUS_DB").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/var/lib/patronus/config.db"));
    match std::fs::metadata(&dbp) {
        Ok(m) => println!(
            "  {:<22} {} ({} KiB)",
            "Config store:",
            dbp.display(),
            m.len() / 1024
        ),
        Err(e) => println!(
            "  {:<22} {} ({})",
            "Config store:",
            dbp.display().to_string().red(),
            e
        ),
    }
    println!();

    if core_down.is_empty() {
        Ok(())
    } else {
        println!("{} {}", "Not running:".red().bold(), core_down.join(", "));
        std::process::exit(1)
    }
}
