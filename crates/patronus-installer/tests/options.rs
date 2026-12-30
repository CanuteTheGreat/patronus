//! Options that would do nothing are refused: `--disk` and `--yes` only mean something with `--config`,
//! and `--tui` cannot be combined with the unattended options.
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_patronus-install"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn disk_without_config_is_an_error() {
    let o = run(&["--disk", "/dev/null"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--config"));
}

#[test]
fn yes_without_config_is_an_error() {
    assert_eq!(run(&["--yes"]).status.code(), Some(2));
}

#[test]
fn tui_with_config_is_an_error() {
    assert_eq!(run(&["--tui", "--config", "x.toml"]).status.code(), Some(2));
}

#[test]
fn help_has_examples() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).contains("Examples:"));
}
