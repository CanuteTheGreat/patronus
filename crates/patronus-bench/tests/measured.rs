//! The benchmarks measure; the ones that could not were removed and say so.
use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_patronus-bench"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn removed_benchmarks_fail_and_name_iperf3() {
    for sub in ["nat", "vpn", "firewall-rules"] {
        let o = run(&[sub, "--rules", "1000"]);
        assert_eq!(o.status.code(), Some(2), "{sub}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("iperf3"),
            "{sub}"
        );
    }
}

#[test]
fn latency_is_measured_not_fixed() {
    let o = run(&["latency", "--count", "200", "--size", "64"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("local echo server"), "{t}");
}

#[test]
fn latency_to_a_closed_port_fails() {
    let o = run(&["latency", "--count", "3", "--target", "127.0.0.1:1"]);
    assert_ne!(o.status.code(), Some(0));
}

#[test]
fn connection_rate_counts_real_connects() {
    let o = run(&["connection-rate", "--duration", "1", "--workers", "2"]);
    assert_eq!(o.status.code(), Some(0));
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(
        !t.contains("50000") && !t.contains("1650"),
        "fixed numbers: {t}"
    );
}
