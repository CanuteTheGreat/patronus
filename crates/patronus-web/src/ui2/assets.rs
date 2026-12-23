//! Compiled-in assets of the new UI, served at `/ui2/a/<name>` with an ETag and a revalidating cache
//! (a phone reloading a page does not re-download them; an upgrade is picked up at once).
//! Public (no session): they hold no data, and the login page needs them.

use crate::state::AppState;
use axum::{
    extract::Path,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};

pub struct Asset {
    pub name: &'static str,
    pub content_type: &'static str,
    pub body: &'static str,
}

const JS: &str = "application/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";

/// The vendored kit (pinned in ui-kit/kit.pin) and lane A's page scripts.
pub const CORE: &[Asset] = &[
    Asset {
        name: "kit.css",
        content_type: CSS,
        body: include_str!("../../ui-kit/kit.css"),
    },
    Asset {
        name: "kit.js",
        content_type: JS,
        body: include_str!("../../ui-kit/kit.js"),
    },
    Asset {
        name: "shell.js",
        content_type: JS,
        body: include_str!("../../ui2/js/shell.js"),
    },
    Asset {
        name: "login.js",
        content_type: JS,
        body: include_str!("../../ui2/js/login.js"),
    },
    Asset {
        name: "firstrun.js",
        content_type: JS,
        body: include_str!("../../ui2/js/firstrun.js"),
    },
    Asset {
        name: "wizard.js",
        content_type: JS,
        body: include_str!("../../ui2/js/wizard.js"),
    },
    Asset {
        name: "overview.js",
        content_type: JS,
        body: include_str!("../../ui2/js/overview.js"),
    },
    Asset {
        name: "review.js",
        content_type: JS,
        body: include_str!("../../ui2/js/review.js"),
    },
];

fn find(name: &str) -> Option<&'static Asset> {
    CORE.iter()
        .find(|a| a.name == name)
        .or_else(|| super::lanes::assets().into_iter().find(|a| a.name == name))
}

/// Strong ETag from the content (FNV-1a 64): changes exactly when the bytes change.
fn etag(body: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in body.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("\"{h:016x}\"")
}

async fn serve(Path(name): Path<String>, headers: HeaderMap) -> Response {
    let Some(a) = find(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let tag = etag(a.body);
    let mut h = HeaderMap::new();
    h.insert(header::ETAG, HeaderValue::from_str(&tag).unwrap());
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=0, must-revalidate"),
    );
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(a.content_type),
    );
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        == Some(tag.as_str())
    {
        return (StatusCode::NOT_MODIFIED, h).into_response();
    }
    (h, a.body).into_response()
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/ui2/a/:name", get(serve))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_served() {
        let mut seen = std::collections::HashSet::new();
        for a in CORE.iter().chain(crate::ui2::lanes::assets()) {
            assert!(seen.insert(a.name), "duplicate asset {}", a.name);
            assert!(!a.body.is_empty(), "{} is empty", a.name);
        }
        assert!(find("kit.js").is_some() && find("nope.js").is_none());
    }

    #[test]
    fn etag_changes_with_content() {
        assert_ne!(etag("a"), etag("b"));
        assert_eq!(etag("a"), etag("a"));
    }
}
