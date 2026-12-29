//! The help standard, as tests that CI runs (`cargo test -p patronus-cli help_standard`):
//! no empty or "Manage X" text, every top-level command in a group, every command with an example
//! that really parses, 80 columns, no colour needed, a command without arguments shows its help
//! and exits 2, errors say what happened and what to do, and every command and option of the
//! last published build still parses (tests/golden/cli-compat.txt).

use crate::help::{self, GROUPS, HIDDEN_GROUPS};
use clap::error::ErrorKind;
use clap::Command;
use std::collections::HashMap;

/// Every command below the root, with its path ("guest set"), hidden ones included.
fn all(root: &Command) -> Vec<(String, &Command)> {
    fn walk<'a>(c: &'a Command, path: &str, out: &mut Vec<(String, &'a Command)>) {
        for s in c.get_subcommands() {
            if s.get_name() == "help" {
                continue;
            }
            let p = if path.is_empty() {
                s.get_name().to_string()
            } else {
                format!("{path} {}", s.get_name())
            };
            out.push((p.clone(), s));
            walk(s, &p, out);
        }
    }
    let mut out = Vec::new();
    walk(root, "", &mut out);
    out
}

/// Fail with the list of problems (the first 60 of them: the count says how many).
fn report(bad: &[String]) {
    assert!(
        bad.is_empty(),
        "{} problems:\n{}",
        bad.len(),
        bad.iter().take(60).cloned().collect::<Vec<_>>().join("\n")
    );
}

fn built() -> Command {
    let mut c = help::command();
    c.build();
    c
}

#[test]
fn help_standard_texts_are_there_and_plain() {
    let root = built();
    let mut bad = Vec::new();
    for (path, c) in all(&root) {
        let about = c.get_about().map(|s| s.to_string()).unwrap_or_default();
        if about.trim().is_empty() || about.starts_with("Manage ") || about.starts_with("Usage:") {
            bad.push(format!("{path}: text is empty or 'Manage ...': {about:?}"));
        }
        let top = path.split(' ').next().unwrap();
        let hidden = root.find_subcommand(top).is_some_and(|t| t.is_hide_set());
        if !hidden && about.chars().count() > 70 {
            bad.push(format!("{path}: one-line text longer than 70: {about}"));
        }
        for a in c.get_arguments() {
            if a.get_id() == "help" || a.get_id() == "version" || a.is_hide_set() {
                continue;
            }
            let h = a.get_help().map(|s| s.to_string()).unwrap_or_default();
            if h.trim().is_empty() || h.starts_with("Manage ") {
                bad.push(format!(
                    "{path}: option/argument {} has no text",
                    a.get_id()
                ));
            }
        }
    }
    report(&bad);
}

#[test]
fn help_standard_every_top_level_command_is_in_a_group() {
    let root = built();
    let entries = help::tables();
    let by: HashMap<&str, &help::H> = entries.iter().map(|h| (h.0, *h)).collect();
    let mut bad = Vec::new();
    for s in root.get_subcommands().filter(|s| s.get_name() != "help") {
        match by.get(s.get_name()) {
            None => bad.push(format!(
                "{}: no entry in any area's HELP table",
                s.get_name()
            )),
            Some(h) => {
                let hidden_group = HIDDEN_GROUPS.contains(&h.1);
                if !hidden_group && !GROUPS.contains(&h.1) {
                    bad.push(format!("{}: unknown group {:?}", s.get_name(), h.1));
                }
                if hidden_group != s.is_hide_set() {
                    bad.push(format!(
                        "{}: hidden does not match group {:?}",
                        s.get_name(),
                        h.1
                    ));
                }
            }
        }
    }
    // every entry names a command that exists
    let paths: Vec<String> = all(&root).into_iter().map(|p| p.0).collect();
    for h in &entries {
        if !paths.iter().any(|p| p == h.0) {
            bad.push(format!(
                "{}: HELP entry for a command that does not exist",
                h.0
            ));
        }
        if h.0.contains(' ') && !h.1.is_empty() {
            bad.push(format!("{}: only top-level commands have a group", h.0));
        }
    }
    report(&bad);
}

#[test]
fn help_standard_every_command_has_an_example_that_parses() {
    let root = built();
    let mut bad = Vec::new();
    for (path, c) in all(&root) {
        // old names, services and samples are hidden: their help text is checked, an example is
        // required only where a person is sent to (the visible commands)
        let top = path.split(' ').next().unwrap();
        if root.find_subcommand(top).is_some_and(|t| t.is_hide_set()) {
            continue;
        }
        let after = c
            .get_after_help()
            .map(|s| s.to_string())
            .unwrap_or_default();
        if !after.contains("Examples:") {
            bad.push(format!("{path}: no example"));
            continue;
        }
        for line in after.lines().skip(1) {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            // `echo x | patronus ...` and `patronus ... > file`: only the command itself is parsed
            let line = line.rsplit_once("| ").map(|x| x.1).unwrap_or(line);
            let line = line.split(" > ").next().unwrap();
            let mut words: Vec<String> = Vec::new();
            let mut cur = String::new();
            let mut quoted = false;
            for ch in line.chars() {
                match ch {
                    '"' => quoted = !quoted,
                    ' ' if !quoted => {
                        if !cur.is_empty() {
                            words.push(std::mem::take(&mut cur));
                        }
                    }
                    _ => cur.push(ch),
                }
            }
            if !cur.is_empty() {
                words.push(cur);
            }
            if words.first().map(|w| w.as_str()) != Some("patronus") {
                bad.push(format!(
                    "{path}: example does not start with patronus: {line}"
                ));
                continue;
            }
            if let Err(e) = help::command().try_get_matches_from(&words) {
                bad.push(format!(
                    "{path}: example does not parse: {line}: {:?}",
                    e.kind()
                ));
                let _ = e;
            }
        }
    }
    report(&bad);
}

#[test]
fn help_standard_80_columns_and_no_colour_codes() {
    let mut root = built();
    let mut texts = vec![(
        "patronus".to_string(),
        help::plain_help(&mut root, false),
        help::plain_help(&mut root, true),
    )];
    let paths: Vec<String> = all(&root).into_iter().map(|p| p.0).collect();
    for p in paths {
        let mut c = built();
        let mut cur = &mut c;
        for w in p.split(' ') {
            cur = cur.find_subcommand_mut(w).unwrap();
        }
        texts.push((
            p.clone(),
            help::plain_help(cur, false),
            help::plain_help(cur, true),
        ));
    }
    let mut bad = Vec::new();
    for (p, short, long) in texts {
        for (kind, t) in [("-h", short), ("--help", long)] {
            for l in t.lines() {
                if l.chars().count() > 80 {
                    bad.push(format!("{p} {kind}: {} columns: {l}", l.chars().count()));
                }
            }
            if t.contains('\x1b') {
                bad.push(format!("{p} {kind}: colour codes in plain output"));
            }
        }
    }
    report(&bad);
}

#[test]
fn help_standard_top_level_help_is_grouped_with_a_start_block() {
    let mut root = built();
    let t = help::plain_help(&mut root, true);
    let mut last = 0;
    for g in GROUPS {
        let at = t
            .find(&format!("\n{g}:\n"))
            .unwrap_or_else(|| panic!("group {g} missing"));
        assert!(at > last, "group {g} out of order");
        last = at;
    }
    let start = t.find("\nStart here:\n").expect("start block");
    assert!(start > last, "the start block comes last");
    let examples = t[start..]
        .lines()
        .filter(|l| l.trim_start().starts_with("patronus "))
        .count();
    assert!(
        (3..=5).contains(&examples),
        "3 to 5 examples, got {examples}"
    );
    // every visible top-level command is listed exactly once
    for s in root
        .get_subcommands()
        .filter(|s| !s.is_hide_set() && s.get_name() != "help")
    {
        let n = t
            .lines()
            .filter(|l| l.starts_with(&format!("  {} ", s.get_name())))
            .count();
        assert_eq!(n, 1, "{} is listed {n} times", s.get_name());
    }
}

fn exit_of(args: &[&str]) -> Option<(ErrorKind, i32)> {
    help::command()
        .try_get_matches_from(args)
        .err()
        .map(|e| (e.kind(), e.exit_code()))
}

#[test]
fn help_standard_a_command_without_arguments_shows_its_help_and_exits_2() {
    let root = built();
    let mut bad = Vec::new();
    // the program itself
    for (path, c) in all(&root) {
        let needs = c.is_subcommand_required_set()
            || c.get_arguments()
                .any(|a| a.is_required_set() && !a.is_global_set());
        if !needs {
            continue;
        }
        let mut args = vec!["patronus"];
        args.extend(path.split(' '));
        match exit_of(&args) {
            Some((ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand, 2)) => {}
            other => bad.push(format!("{path}: {other:?}")),
        }
    }
    report(&bad);
}

#[test]
fn help_standard_errors_say_what_happened_and_what_to_do() {
    let text =
        |args: &[&str]| help::error_text(&help::command().try_get_matches_from(args).unwrap_err());
    let t = text(&["patronus", "stauts"]);
    assert!(
        t.starts_with("error: 'stauts' is not a command of 'patronus'"),
        "{t}"
    );
    assert!(t.contains("Did you mean: patronus status"), "{t}");
    assert!(
        t.contains("Run 'patronus --help' to list the commands."),
        "{t}"
    );
    let t = text(&["patronus", "guest", "sett"]);
    assert!(t.contains("Did you mean: patronus guest set"), "{t}");
    let t = text(&["patronus", "status", "--detail"]);
    assert!(
        t.contains("'--detail' is not an option of 'patronus status'"),
        "{t}"
    );
    assert!(t.contains("Did you mean: --detailed"), "{t}");
    let t = text(&["patronus", "cron", "remove", "a", "b"]);
    assert!(
        t.contains("unexpected argument 'b' for 'patronus cron remove'"),
        "{t}"
    );
    assert!(t.contains("Run 'patronus cron remove --help'"), "{t}");
    for l in t.lines() {
        assert!(l.chars().count() <= 80, "{l}");
    }
    assert_eq!(exit_of(&["patronus", "stauts"]).unwrap().1, 2);
}

#[test]
fn help_standard_old_commands_still_parse() {
    // `path|option option ...` for every command of the last published build, hidden or not
    let list = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/cli-compat.txt"
    ))
    .unwrap();
    let root = built();
    let mut known: HashMap<String, &Command> = HashMap::new();
    for (path, c) in all(&root) {
        // the command's aliases are names of the old build too (`config revisions`)
        let parent = path
            .rsplit_once(' ')
            .map(|x| format!("{} ", x.0))
            .unwrap_or_default();
        for al in c.get_all_aliases() {
            known.insert(format!("{parent}{al}"), c);
        }
        known.insert(path, c);
    }
    let mut bad = Vec::new();
    let mut n = 0;
    for line in list
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
    {
        n += 1;
        let (path, opts) = line.split_once('|').unwrap();
        let Some(c) = known.get(path) else {
            bad.push(format!("{path}: command is gone"));
            continue;
        };
        for o in opts.split_whitespace() {
            if let Some(name) = o.strip_prefix("arg:") {
                if !c.get_arguments().any(|a| a.get_id().as_str() == name) {
                    bad.push(format!("{path}: argument {name} is gone"));
                }
                continue;
            }
            let found = c.get_arguments().any(|a| {
                a.get_long().map(|l| format!("--{l}")).as_deref() == Some(o)
                    || a.get_short().map(|s| format!("-{s}")).as_deref() == Some(o)
                    || a.get_all_aliases()
                        .is_some_and(|al| al.iter().any(|x| format!("--{x}") == o))
            });
            if !found {
                bad.push(format!("{path}: option {o} is gone"));
            }
        }
        // a command that parsed before parses now: its `--help` works
        let mut args = vec!["patronus"];
        args.extend(path.split(' '));
        args.push("--help");
        match exit_of(&args) {
            Some((ErrorKind::DisplayHelp, 0)) => {}
            other => bad.push(format!("{path} --help: {other:?}")),
        }
    }
    assert!(n >= 20, "the list of old commands is too short ({n})");
    report(&bad);
}

#[test]
fn help_standard_completions_are_current() {
    let root = built();
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../gentoo/net-firewall/patronus/files/"
    );
    for (file, text) in [
        (
            "patronus.bash-completion",
            crate::areas::completions::bash(&root),
        ),
        (
            "patronus.fish-completion",
            crate::areas::completions::fish(&root),
        ),
    ] {
        let path = format!("{dir}{file}");
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, &text).unwrap();
            continue;
        }
        let have = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(have == text, "{file} is out of date: UPDATE_GOLDEN=1 cargo test -p patronus-cli help_standard_completions");
    }
}
