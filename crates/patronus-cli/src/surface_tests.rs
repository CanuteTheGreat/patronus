//! The command-line surface of `patronus`, pinned: every command path with its `--help`
//! text (flags, arguments, subcommand order) is compared with `tests/golden/cli-surface.txt`.
//!
//! Registering a command must not change this file unless the command itself is new or
//! changed; regenerate with `UPDATE_GOLDEN=1 cargo test -p patronus-cli --bin patronus-cli surface`.

use super::Cli;
use clap::{Command, CommandFactory};

fn walk(cmd: &mut Command, out: &mut String) {
    let name = cmd.get_bin_name().unwrap_or(cmd.get_name()).to_string();
    let aliases: Vec<&str> = cmd.get_all_aliases().collect();
    out.push_str(&format!(
        "=== {name} hidden={} aliases={aliases:?}\n",
        cmd.is_hide_set()
    ));
    out.push_str(&cmd.render_long_help().to_string());
    out.push('\n');
    for sub in cmd.get_subcommands_mut() {
        walk(sub, out);
    }
}

pub(crate) fn surface() -> String {
    let mut root = Cli::command().term_width(100);
    root.build();
    let mut out = String::new();
    walk(&mut root, &mut out);
    out
}

// The command set depends on these features; with fewer of them the surface is smaller.
#[cfg(all(
    feature = "web",
    feature = "ha",
    feature = "guest",
    feature = "gitops",
    feature = "certs",
    feature = "plugins",
    feature = "uci-import",
    feature = "wifi-ap"
))]
#[test]
fn cli_surface_is_unchanged() {
    let got = surface();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/cli-surface.txt");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(path).unwrap();
    assert!(
        got == want,
        "the CLI surface (commands, --help) changed; if intended run with UPDATE_GOLDEN=1"
    );
}
