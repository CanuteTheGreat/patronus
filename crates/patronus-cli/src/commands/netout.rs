//! Output choice shared by the list/show commands of `patronus dhcp`, `route` and `gateway`:
//! `--output text` (the default, for people) or `--output json` (stable keys, the same objects the
//! web API returns).

/// The values of `--output`.
pub const FORMATS: &[&str] = &["text", "json"];

pub fn is_json(output: &str) -> bool {
    output == "json"
}

/// A JSON value, indented, with a final newline.
pub fn to_text(v: &serde_json::Value) -> anyhow::Result<String> {
    Ok(format!("{}\n", serde_json::to_string_pretty(v)?))
}

/// `println!` into a string (the commands build their output so tests can read it).
#[macro_export]
macro_rules! outln {
    ($out:expr) => { $out.push('\n') };
    ($out:expr, $($arg:tt)*) => {{
        use std::fmt::Write as _;
        let _ = writeln!($out, $($arg)*);
    }};
}
