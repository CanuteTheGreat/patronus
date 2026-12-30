//! API keys for automation (lane H): the gate side. The store, the scopes and the token rules
//! are `patronus_config::api_keys` (shared with `patronus api-key`); this file reads the token
//! of a request and carries the key through it.

pub use patronus_config::api_keys::*;

/// The token of a request: `Authorization: Bearer ...` or `X-API-Key`.
pub fn request_token(headers: &axum::http::HeaderMap) -> Option<String> {
    if let Some(v) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let (scheme, rest) = v.split_once(' ')?;
        if scheme.eq_ignore_ascii_case("bearer") {
            return Some(rest.trim().to_string());
        }
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_string())
}

/// Set on a request by the auth gate when it carried a valid key.
#[derive(Debug, Clone)]
pub struct ApiKeyPrincipal(pub ApiKey);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_token_is_read_from_either_header() {
        use axum::http::{header, HeaderMap, HeaderValue};
        let mut h = HeaderMap::new();
        assert_eq!(request_token(&h), None);
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer pat_abc"),
        );
        assert_eq!(request_token(&h).as_deref(), Some("pat_abc"));
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bearer  pat_abc "),
        );
        assert_eq!(request_token(&h).as_deref(), Some("pat_abc"));
        let mut h = HeaderMap::new();
        h.insert("x-api-key", HeaderValue::from_static("pat_xyz"));
        assert_eq!(request_token(&h).as_deref(), Some("pat_xyz"));
        let mut h = HeaderMap::new();
        h.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Zm9v"),
        );
        assert_eq!(request_token(&h), None);
    }
}
