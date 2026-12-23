//! Error types for Patronus

use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Network error: {0}")]
    Network(String),

    #[error("Firewall error: {0}")]
    Firewall(String),

    #[error("Service error: {0}")]
    Service(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Unknown error: {0}")]
    Unknown(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Marker that tells the web layer a request failed only because a program
/// of an optional component is not installed: `[missing-program:<component>]`
/// at the start of the message. The component id is one of the Packages
/// catalog (`patronus_network::packages::CATALOG`), so the UI can offer to
/// install it instead of showing a bare failure.
pub const MISSING_PROGRAM_TAG: &str = "[missing-program:";

impl Error {
    /// A service/network error because the program of `component` is not installed.
    pub fn missing_program(component: &str, message: impl AsRef<str>) -> Self {
        Error::Service(format!(
            "{MISSING_PROGRAM_TAG}{component}] {}",
            message.as_ref()
        ))
    }

    /// Tag an existing "program missing" error with the component that provides it.
    pub fn tag_missing(self, component: &str) -> Self {
        match self {
            Error::Service(m) | Error::Network(m) if !m.contains(MISSING_PROGRAM_TAG) => {
                Error::missing_program(component, m)
            }
            e => e,
        }
    }
}

/// Split a tagged message into (component id, plain message), looking anywhere in
/// `text` (errors get wrapped by prefixes such as "Service error: ").
pub fn parse_missing_program(text: &str) -> Option<(String, String)> {
    let at = text.find(MISSING_PROGRAM_TAG)?;
    let rest = &text[at + MISSING_PROGRAM_TAG.len()..];
    let end = rest.find(']')?;
    let id = &rest[..end];
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return None;
    }
    let plain = format!("{}{}", &text[..at], rest[end + 1..].trim_start());
    Some((id.to_string(), plain))
}

#[cfg(test)]
mod missing_program_tests {
    use super::*;

    #[test]
    fn tag_round_trips_through_wrapping() {
        let e = Error::missing_program("keepalived", "high availability needs keepalived");
        let shown = e.to_string();
        assert!(shown.starts_with("Service error: [missing-program:keepalived]"));
        let (id, plain) = parse_missing_program(&shown).unwrap();
        assert_eq!(id, "keepalived");
        assert_eq!(plain, "Service error: high availability needs keepalived");
        assert!(parse_missing_program("plain failure").is_none());
        assert!(parse_missing_program("[missing-program:a b] x").is_none());
        // tagging twice keeps the first tag
        let t = Error::Service("x".into()).tag_missing("a").tag_missing("b");
        assert!(t.to_string().contains("[missing-program:a]") && !t.to_string().contains(":b]"));
    }
}
