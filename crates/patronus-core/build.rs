//! The one place the build's identity enters Patronus.
//!
//! The build (CI, the ebuild, the image build) hands in three environment variables:
//!   PATRONUS_BUILD_COMMIT   git commit of the source (7-40 hex digits)
//!   PATRONUS_BUILD_EPOCH    commit time in seconds since 1970 UTC (never the clock of the build host)
//!   PATRONUS_BUILD_CHANNEL  `release` or `daily`
//! A value that is missing or malformed becomes the text `unknown`: nothing is guessed, git is not run
//! and the clock is not read here, so the same source built twice gives the same binary.
use std::env;

fn clean(name: &str, ok: impl Fn(&str) -> bool) -> String {
    println!("cargo:rerun-if-env-changed={name}");
    match env::var(name) {
        Ok(v) if ok(v.trim()) => v.trim().to_ascii_lowercase(),
        _ => "unknown".to_string(),
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let commit = clean("PATRONUS_BUILD_COMMIT", |v| {
        (7..=40).contains(&v.len()) && v.chars().all(|c| c.is_ascii_hexdigit())
    });
    let epoch = clean("PATRONUS_BUILD_EPOCH", |v| {
        !v.is_empty() && v.len() <= 11 && v.chars().all(|c| c.is_ascii_digit())
    });
    let channel = clean("PATRONUS_BUILD_CHANNEL", |v| {
        v.eq_ignore_ascii_case("release") || v.eq_ignore_ascii_case("daily")
    });
    println!("cargo:rustc-env=PATRONUS_BI_COMMIT={commit}");
    println!("cargo:rustc-env=PATRONUS_BI_EPOCH={epoch}");
    println!("cargo:rustc-env=PATRONUS_BI_CHANNEL={channel}");
}
