// area-order: 35
//! `patronus services`: the commands that the init system, hostapd and the update path run, the old
//! names of commands that moved, and the sample commands (registered by build.rs).

use crate::help::{self, H};
use crate::Ctx;
use clap::Subcommand;

#[derive(Subcommand)]
pub enum Cmd {
    /// List the commands the init system runs, and the old names
    Services,
}

fn section(out: &mut String, title: &str, group: &str, rows: &[&H]) {
    let mut rows: Vec<&&H> = rows.iter().filter(|h| h.1 == group && !h.0.contains(' ')).collect();
    if rows.is_empty() {
        return;
    }
    rows.sort_by_key(|h| h.0);
    out.push_str(title);
    out.push('\n');
    for h in rows {
        out.push_str(&format!("  {:<18}{}\n", h.0, h.2));
    }
    out.push('\n');
}

/// The text of `patronus services`.
pub fn text(entries: &[&H]) -> String {
    let mut out = String::new();
    section(
        &mut out,
        "Started by the init system or by another program, not by hand:",
        help::SERVICES,
        entries,
    );
    section(
        &mut out,
        "Old names (they keep working, with the same output and exit code):",
        help::OLD,
        entries,
    );
    section(
        &mut out,
        "Samples of the first prototype (they use a sample file, not the router):",
        help::SAMPLES,
        entries,
    );
    out.push_str("Run `patronus COMMAND --help` for the details of any of them.\n");
    out
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Services => print!("{}", text(&help::tables())),
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[H] = &[H(
    "services",
    help::ROUTER,
    "List the commands the init system runs, and old names",
    "patronus services",
)];
