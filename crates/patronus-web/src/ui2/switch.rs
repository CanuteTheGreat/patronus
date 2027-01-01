//! Who sees the new UI. Order, first match wins:
//! 1. `?ui=2` / `?ui=1` in the address (also remembered: for the signed-in user, and in a cookie for the login page);
//! 2. the signed-in user's own setting (`system_config` key `ui.user.<name>`, set from the user menu);
//! 3. the browser cookie `patronus_ui` (so the login page matches what the person last used);
//! 4. the unit's default: the database's `ui.default` (set on the System page / API; an old `[web] ui` in patronus.toml is imported once), then `PATRONUS_WEB_UI=v2`.
//!    Nothing set = the old UI, which is untouched when v2 is off.

use crate::state::AppState;
use axum::http::{header, HeaderMap, HeaderValue, Uri};
use axum::response::Response;

pub const COOKIE: &str = "patronus_ui";
const USER_KEY_PREFIX: &str = "ui.user.";

fn user_key(user: &str) -> String {
    let safe: String = user
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    format!("{USER_KEY_PREFIX}{safe}")
}

/// `ui=2` / `ui=v2` -> Some(true), `ui=1` / `ui=v1` -> Some(false).
pub fn query_choice(uri: &Uri) -> Option<bool> {
    uri.query()?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k != "ui" {
            return None;
        }
        match v {
            "2" | "v2" => Some(true),
            "1" | "v1" => Some(false),
            _ => None,
        }
    })
}

pub fn cookie_choice(headers: &HeaderMap) -> Option<bool> {
    // HTTP/2 sends each cookie as its own header field
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .find_map(|c| {
            let (k, v) = c.trim().split_once('=')?;
            (k == COOKIE).then(|| v == "2")
        })
}

/// `[web] ui` of patronus.toml text: "v2" / "2" = new UI for everyone by default.
pub fn toml_default(text: &str) -> Option<bool> {
    #[derive(serde::Deserialize, Default)]
    struct F {
        #[serde(default)]
        web: W,
    }
    #[derive(serde::Deserialize, Default)]
    struct W {
        ui: Option<String>,
    }
    let f: F = toml::from_str(text).ok()?;
    match f.web.ui?.trim().to_ascii_lowercase().as_str() {
        "v2" | "2" | "new" => Some(true),
        "v1" | "1" | "old" => Some(false),
        _ => None,
    }
}

/// The unit's default: the database's `ui.default` (the old `[web] ui` of patronus.toml is imported into it once),
/// then `PATRONUS_WEB_UI` of the unit. Nothing set = the old UI.
pub async fn unit_default(state: &AppState) -> bool {
    if let Ok(Some(v)) = state.config_store.load_system_config("ui.default").await {
        match v.trim() {
            "v2" => return true,
            "v1" => return false,
            _ => {}
        }
    }
    unit_default_env().unwrap_or(false)
}

pub fn unit_default_env() -> Option<bool> {
    match std::env::var("PATRONUS_WEB_UI")
        .ok()?
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "v2" | "2" => Some(true),
        "v1" | "1" => Some(false),
        _ => None,
    }
}

pub async fn user_choice(state: &AppState, user: &str) -> Option<bool> {
    let v = state
        .config_store
        .load_system_config(&user_key(user))
        .await
        .ok()
        .flatten()?;
    match v.trim() {
        "2" => Some(true),
        "1" => Some(false),
        _ => None,
    }
}

pub async fn remember(state: &AppState, user: &str, v2: bool) {
    let _ = state
        .config_store
        .save_system_config(&user_key(user), if v2 { "2" } else { "1" })
        .await;
}

pub async fn wants_v2(
    state: &AppState,
    headers: &HeaderMap,
    uri: &Uri,
    user: Option<&str>,
) -> bool {
    if let Some(q) = query_choice(uri) {
        return q;
    }
    if let Some(u) = user {
        if let Some(c) = user_choice(state, u).await {
            return c;
        }
    }
    if let Some(c) = cookie_choice(headers) {
        return c;
    }
    unit_default(state).await
}

pub fn cookie_value(v2: bool) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE}={}; Path=/; Max-Age=31536000; SameSite=Strict; Secure",
        if v2 { "2" } else { "1" }
    ))
    .expect("static cookie")
}

/// `?ui=` in the address is a choice: remember it for the user and in the browser.
pub async fn persist_query_choice(
    state: &AppState,
    uri: &Uri,
    user: Option<&str>,
    r: &mut Response,
) {
    if let Some(q) = query_choice(uri) {
        if let Some(u) = user {
            remember(state, u, q).await;
        }
        r.headers_mut().append(header::SET_COOKIE, cookie_value(q));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_wins_and_parses() {
        assert_eq!(query_choice(&"/?ui=2".parse().unwrap()), Some(true));
        assert_eq!(query_choice(&"/x?a=1&ui=1".parse().unwrap()), Some(false));
        assert_eq!(query_choice(&"/?ui=3".parse().unwrap()), None);
        assert_eq!(query_choice(&"/".parse().unwrap()), None);
    }

    #[test]
    fn toml_key_is_honoured() {
        assert_eq!(toml_default("[web]\nui = \"v2\"\n"), Some(true));
        assert_eq!(toml_default("[web]\nui = \"v1\"\n"), Some(false));
        assert_eq!(toml_default("[web]\nhttps_port = 443\n"), None);
        assert_eq!(toml_default("not toml ["), None);
    }

    #[test]
    fn cookie_is_read() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=b; patronus_ui=2"),
        );
        assert_eq!(cookie_choice(&h), Some(true));
        assert_eq!(cookie_choice(&HeaderMap::new()), None);
    }

    #[test]
    fn user_key_is_sanitised() {
        assert_eq!(user_key("ro n/../x"), "ui.user.ron..x");
    }
}
