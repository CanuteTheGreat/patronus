//! An unknown or missing CNI_COMMAND is an error answer (CNI spec: code 4, JSON on stdout), never a silent success.
use std::process::Command;

fn run(cmd: Option<&str>) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_patronus-cni"));
    c.env_remove("CNI_COMMAND");
    if let Some(v) = cmd {
        c.env("CNI_COMMAND", v);
    }
    c.output().unwrap()
}

#[test]
fn unknown_command_fails_with_a_cni_error() {
    let o = run(Some("BOGUS"));
    assert_eq!(o.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["code"], 4);
    assert!(v["msg"].as_str().unwrap().contains("BOGUS"));
}

#[test]
fn missing_command_fails() {
    let o = run(None);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn version_still_works() {
    let o = run(Some("VERSION"));
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).contains("cniVersion"));
}

#[test]
fn help_is_not_ignored() {
    let o = Command::new(env!("CARGO_BIN_EXE_patronus-cni"))
        .arg("--help")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).contains("CNI_COMMAND"));
}
