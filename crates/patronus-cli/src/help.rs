//! The help standard of `patronus`: one place that turns the command tree into help a person can
//! use, and the error text that goes with it.
//!
//! Every area file (`src/areas/<name>.rs`) may define `pub const HELP: &[H]`: one entry per
//! command path, with a one-line text starting with a verb, an example and, for a top-level
//! command, the group it is listed under. build.rs collects the tables of all areas (no shared
//! list). [`command`] is the one place that builds the `clap::Command` the program parses with:
//! it puts the texts in, builds the grouped top-level help, and makes a command that needs
//! arguments show its help (exit 2) when it is given none.
//!
//! The rules (checked by `help_standard_tests`, run by CI): no empty text and no "Manage X"; every
//! top-level command is in a group; every command has an example; every help line is at most 80
//! columns; no colour is needed to read anything.

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::{Command, CommandFactory};
use std::collections::HashMap;
use std::fmt::Write as _;

/// One help entry: `path` ("guest set"), `group` (top-level commands only, else ""), the one-line
/// `about` (starts with a verb, at most 58 characters) and the `example` (one or more lines).
pub struct H(
    pub &'static str,
    pub &'static str,
    pub &'static str,
    pub &'static str,
);

pub const NET: &str = "Internet and network";
pub const FW: &str = "Firewall";
pub const VPN: &str = "VPN";
pub const WIFI: &str = "Wi-Fi";
pub const SEC: &str = "Users and security";
pub const UPD: &str = "Updates and backup";
pub const ROUTER: &str = "This router";
pub const AUTO: &str = "Automation";
/// Shown in `patronus --help`, most used first.
pub const GROUPS: &[&str] = &[NET, FW, VPN, WIFI, SEC, UPD, ROUTER, AUTO];
/// Started by the init system or by another program, not typed by hand: hidden from the top
/// level, listed by `patronus services`.
pub const SERVICES: &str = "Services";
/// The old names of commands that moved (they keep working, same output, same exit code).
pub const OLD: &str = "Old names";
/// Commands of the first prototype that were removed: they print what to use instead and exit 2.
pub const SAMPLES: &str = "Removed";
pub const HIDDEN_GROUPS: &[&str] = &[SERVICES, OLD, SAMPLES];

/// The longest `about` of a top-level command so that `  name<pad>text` fits 80 columns.
#[allow(dead_code)]
pub const MAX_ABOUT: usize = 58;
const NAME_COL: usize = 18;

pub fn tables() -> Vec<&'static H> {
    crate::areas::help_tables()
        .into_iter()
        .flat_map(|t| t.iter())
        .collect()
}

fn indent(example: &str) -> String {
    example
        .lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Keep the old text under `--help` when it says more than the new one-liner.
fn keep_old(old: &str, new: &str) -> bool {
    let old = old.trim();
    old != new
        && old.split_whitespace().count() >= 6
        && !old.starts_with("Manage ")
        && !old.starts_with("Usage:")
}

/// The entry of a command path; below an old name (`ha-sync status`) the entry of the new path
/// (`ha sync status`), found through the "Old name of `patronus NEW`" text of the old name.
fn entry<'a>(full: &str, by_path: &HashMap<&str, &'a H>) -> Option<&'a H> {
    if let Some(h) = by_path.get(full) {
        return Some(*h);
    }
    let (top, rest) = full.split_once(' ')?;
    let new = by_path
        .get(top)?
        .2
        .strip_prefix("Old name of `patronus ")?
        .strip_suffix('`')?;
    let new = by_path.get(format!("{new} {rest}").as_str())?;
    Some(*new)
}

fn decorate(mut c: Command, path: &str, by_path: &HashMap<&str, &H>, root: bool) -> Command {
    let full = if root {
        String::new()
    } else if path.is_empty() {
        c.get_name().to_string()
    } else {
        format!("{path} {}", c.get_name())
    };
    if let Some(h) = entry(&full, by_path) {
        let old = c.get_about().map(|s| s.to_string()).unwrap_or_default();
        c = c.about(h.2);
        if keep_old(&old, h.2) {
            c = c.long_about(format!("{}\n\n{}", h.2, old.trim()));
        }
        if !h.3.is_empty() {
            c = c.after_help(format!("Examples:\n{}", indent(h.3)));
        }
        if HIDDEN_GROUPS.contains(&h.1) {
            c = c.hide(true);
        }
    }
    // a command that needs arguments or a subcommand shows its help (exit 2) when given none
    let needs = c.is_subcommand_required_set()
        || c.get_arguments()
            .any(|a| a.is_required_set() && !a.is_global_set());
    if needs {
        c = c.arg_required_else_help(true);
    }
    c.mut_subcommands(|s| decorate(s, &full, by_path, false))
}

/// Plain words for the two things clap adds by itself.
fn polish(c: &mut Command) {
    if c.find_subcommand("help").is_some() {
        *c = std::mem::take(c).mut_subcommand("help", |h| h.about("Show the help of a command"));
    }
    if c.get_arguments().any(|a| a.get_id() == "help") && c.get_name() != "patronus" {
        *c = std::mem::take(c).mut_arg("help", |a| {
            a.help("Show the help (--help for more)")
                .long_help("Show the help (-h is the short form)")
        });
    }
    for s in c.get_subcommands_mut() {
        polish(s);
    }
}

/// A usage line that is longer than 80 columns (many required options) is wrapped.
fn wrap_usage(c: &mut Command) {
    let usage = c.render_usage().to_string();
    let usage = usage
        .trim()
        .strip_prefix("Usage:")
        .unwrap_or(&usage)
        .trim()
        .to_string();
    if usage.chars().count() + 7 > 80 && !usage.contains('\n') {
        let mut out = String::new();
        let mut line = String::new();
        for w in usage.split_whitespace() {
            if !line.is_empty() && line.chars().count() + 1 + w.chars().count() + 7 > 80 {
                out.push_str(&line);
                out.push_str("\n       ");
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(w);
        }
        out.push_str(&line);
        *c = std::mem::take(c).override_usage(out);
    }
    for s in c.get_subcommands_mut() {
        wrap_usage(s);
    }
}

/// The grouped command list of `patronus --help`.
fn grouped(root: &Command, entries: &[&H]) -> String {
    let have: Vec<&str> = root.get_subcommands().map(|s| s.get_name()).collect();
    let mut out = String::new();
    for g in GROUPS {
        let mut rows: Vec<(&str, &str)> = entries
            .iter()
            .filter(|h| h.1 == *g && !h.0.contains(' ') && have.contains(&h.0))
            .map(|h| (h.0, h.2))
            .collect();
        if rows.is_empty() {
            continue;
        }
        rows.sort();
        let _ = writeln!(out, "{g}:");
        for (n, a) in rows {
            let _ = writeln!(out, "  {n:<w$}{a}", w = NAME_COL - 2);
        }
        out.push('\n');
    }
    out
}

const START: &str = "\
Start here:
  patronus status                 Are the services running?
  patronus doctor                 Check the setup, with the fix for each problem
  patronus apply --dry-run        Show what applying the stored settings changes
  patronus update check           Look for updates
  patronus config generations     Show the history of configuration changes

Every command has its own help and examples: patronus guest --help
Not in the command line yet (use the web page): firewall rules and NAT,
interfaces and VLANs, DHCP and DNS, routes and multi-WAN, VPN tunnels, QoS,
intrusion detection. `patronus services` lists what init scripts run.";

/// The command the program parses with, and the one the help tests look at.
pub fn command() -> Command {
    let entries = tables();
    let by_path: HashMap<&str, &H> = entries.iter().map(|h| (h.0, *h)).collect();
    let root = crate::Cli::command();
    let list = grouped(&root, &entries);
    let root = decorate(root, "", &by_path, true);
    let mut root = root.override_usage("patronus [OPTIONS] <COMMAND>").help_template(
        "{about}\n\n{usage-heading} {usage}\n\n{before-help}Common options:\n{options}{after-help}",
    )
    .before_help(list.trim_end().to_string() + "\n")
    .after_help(START)
    .term_width(80);
    // the help flag only exists once the command is built: list it under "Common options"
    root.build();
    for s in root.get_subcommands_mut() {
        wrap_usage(s);
        polish(s);
    }
    root.mut_arg("help", |a| {
        a.help_heading("Common options")
            .help("Show the help (-h short, --help with details)")
    })
}

/// The text of a command's help, plain (no colour codes).
pub fn plain_help(cmd: &mut Command, long: bool) -> String {
    if long {
        cmd.render_long_help().to_string()
    } else {
        cmd.render_help().to_string()
    }
}

fn ctx_strings(e: &clap::Error, kind: ContextKind) -> Vec<String> {
    match e.get(kind) {
        Some(ContextValue::String(s)) => vec![s.clone()],
        Some(ContextValue::Strings(v)) => v.clone(),
        Some(ContextValue::StyledStr(s)) => vec![s.to_string()],
        Some(ContextValue::StyledStrs(v)) => v.iter().map(|s| s.to_string()).collect(),
        _ => Vec::new(),
    }
}

/// The command path of the error ("patronus guest set") taken from its usage line.
fn path_of(e: &clap::Error) -> String {
    let usage = ctx_strings(e, ContextKind::Usage).join(" ");
    let usage = usage.trim().trim_start_matches("Usage:").trim();
    let words: Vec<&str> = usage
        .split_whitespace()
        .take_while(|w| !w.starts_with(['[', '<', '-']))
        .collect();
    if words.is_empty() {
        "patronus".to_string()
    } else {
        words.join(" ")
    }
}

/// Edit distance, for picking the closest of clap's suggestions.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i];
        for j in 1..=b.len() {
            let sub = prev[j - 1] + usize::from(a[i - 1] != b[j - 1]);
            cur.push(sub.min(prev[j] + 1).min(cur[j - 1] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// What happened, what to do (kind by kind), without the parser's dump.
pub fn error_text(e: &clap::Error) -> String {
    let path = path_of(e);
    let bad_arg = ctx_strings(e, ContextKind::InvalidArg).join(", ");
    let bad_val = ctx_strings(e, ContextKind::InvalidValue).join(", ");
    let mut did_you_mean: Vec<String> = Vec::new();
    for k in [
        ContextKind::SuggestedSubcommand,
        ContextKind::SuggestedArg,
        ContextKind::SuggestedValue,
    ] {
        did_you_mean.extend(ctx_strings(e, k));
    }
    let mut out = String::new();
    let help = format!("Run '{path} --help'");
    let (what, todo) = match e.kind() {
        ErrorKind::InvalidSubcommand => (
            format!("'{}' is not a command of '{path}'", bad_arg_or(&bad_arg, e)),
            format!("{help} to list the commands."),
        ),
        ErrorKind::UnknownArgument if !bad_arg.starts_with('-') => (
            format!("unexpected argument '{bad_arg}' for '{path}'"),
            format!("{help} to see which arguments it takes."),
        ),
        ErrorKind::UnknownArgument => (
            format!("'{bad_arg}' is not an option of '{path}'"),
            format!("{help} to list the options."),
        ),
        ErrorKind::MissingRequiredArgument => (
            format!("'{path}' is missing {bad_arg}"),
            format!("{help} for the arguments and an example."),
        ),
        ErrorKind::MissingSubcommand => (
            format!("'{path}' needs a command"),
            format!("{help} to list the commands."),
        ),
        ErrorKind::InvalidValue => {
            let valid = ctx_strings(e, ContextKind::ValidValue);
            (
                format!("'{bad_val}' is not a valid value for '{bad_arg}'"),
                if valid.is_empty() {
                    format!("{help} to see the allowed values.")
                } else {
                    format!("Use one of: {}", valid.join(", "))
                },
            )
        }
        ErrorKind::ValueValidation => {
            use std::error::Error as _;
            let why = e.source().map(|s| format!(": {s}")).unwrap_or_default();
            (
                format!("'{bad_val}' does not fit '{bad_arg}'{why}"),
                format!("{help} to see what '{bad_arg}' takes."),
            )
        }
        ErrorKind::ArgumentConflict => {
            let prior = ctx_strings(e, ContextKind::PriorArg).join(", ");
            (
                format!("'{bad_arg}' cannot be used with '{prior}'"),
                format!("Use only one of them. {help} for the details."),
            )
        }
        ErrorKind::WrongNumberOfValues | ErrorKind::TooManyValues | ErrorKind::TooFewValues => (
            format!("wrong number of values for '{bad_arg}'"),
            format!("{help} to see what '{bad_arg}' takes."),
        ),
        _ => {
            let msg = e.to_string();
            let first = msg
                .lines()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("could not read the command line")
                .trim_start_matches("error: ")
                .to_string();
            (first, format!("{help} for the usage and examples."))
        }
    };
    let _ = writeln!(out, "error: {what}");
    let typed = match e.kind() {
        ErrorKind::InvalidSubcommand => bad_arg_or(&bad_arg, e),
        _ => bad_arg.clone().trim_start_matches('-').to_string(),
    };
    did_you_mean.sort_by_key(|c| distance(&typed, c.trim_start_matches('-')));
    if let Some(s) = did_you_mean.first() {
        let s = if e.kind() == ErrorKind::InvalidSubcommand {
            format!("{path} {s}")
        } else {
            s.clone()
        };
        let _ = writeln!(out, "Did you mean: {s}");
    }
    let _ = writeln!(out, "{todo}");
    out
}

fn bad_arg_or(bad: &str, e: &clap::Error) -> String {
    if bad.is_empty() {
        ctx_strings(e, ContextKind::InvalidSubcommand).join(", ")
    } else {
        bad.to_string()
    }
}

/// Print the error as "what happened, what to do" on stderr and end with clap's exit code (2).
/// Help and the "no arguments" help go the way clap sends them.
pub fn exit_with(e: clap::Error) -> ! {
    match e.kind() {
        ErrorKind::DisplayHelp
        | ErrorKind::DisplayVersion
        | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => e.exit(),
        _ => {
            eprint!("{}", error_text(&e));
            std::process::exit(e.exit_code());
        }
    }
}
