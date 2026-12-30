//! `patronus api-key`: API keys, the same store and rules as the System page
//! (`/api/system/api-keys`, `patronus_config::api_keys`). The token is shown once, at creation.

use super::apply::open_store;
use super::output::{print_json, print_table, Output};
use patronus_config::api_keys::{ApiKey, ApiKeyStore};
use std::path::Path;
use std::sync::Arc;

/// Who the store records as the creator of a key made here.
const ACTOR: &str = "cli";

async fn keys(db: Option<&Path>) -> anyhow::Result<ApiKeyStore> {
    Ok(ApiKeyStore::new(Arc::new(open_store(db).await?)))
}

fn when(t: Option<i64>, never: &str) -> String {
    t.and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| never.to_string())
}

pub async fn list(db: Option<&Path>, output: Output) -> anyhow::Result<()> {
    let list = keys(db).await?.list().await?;
    if output.is_json() {
        // the same shape as GET /api/system/api-keys
        return print_json(&list);
    }
    if list.is_empty() {
        println!("No API keys. Make one with `patronus api-key create NAME`.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = list
        .iter()
        .map(|k| {
            vec![
                k.id.to_string(),
                k.name.clone(),
                format!("{}...", k.prefix),
                k.scope.clone(),
                format!("{} by {}", when(Some(k.created_at), ""), k.created_by),
                when(k.expires_at, "never"),
                when(k.last_used_at, "never"),
            ]
        })
        .collect();
    print_table(
        &[
            "ID",
            "Name",
            "Token",
            "Scope",
            "Created",
            "Expires",
            "Last used",
        ],
        &rows,
    );
    Ok(())
}

pub async fn create(
    db: Option<&Path>,
    name: &str,
    scope: &str,
    expires_in_days: Option<u32>,
    output: Output,
) -> anyhow::Result<()> {
    let (key, token) = keys(db)
        .await?
        .create(name, scope, expires_in_days, ACTOR)
        .await?;
    if output.is_json() {
        // the same shape as the answer of POST /api/system/api-keys
        return print_json(&serde_json::json!({
            "key": key,
            "token": token,
            "note": "Copy the token now: it is not stored and cannot be shown again.",
        }));
    }
    println!(
        "API key {:?} made (id {}, scope {}, expires {}).",
        key.name,
        key.id,
        key.scope,
        when(key.expires_at, "never")
    );
    println!("New token (copy it now, it is not shown again):");
    println!("{token}");
    Ok(())
}

/// The key `which` names: an id, else a name.
fn find<'a>(all: &'a [ApiKey], which: &str) -> Option<&'a ApiKey> {
    which
        .parse::<i64>()
        .ok()
        .and_then(|id| all.iter().find(|k| k.id == id))
        .or_else(|| all.iter().find(|k| k.name == which))
}

pub async fn revoke(db: Option<&Path>, which: &str) -> anyhow::Result<()> {
    let store = keys(db).await?;
    let all = store.list().await?;
    let Some(key) = find(&all, which) else {
        anyhow::bail!("no such API key {which:?} (see `patronus api-key list`)");
    };
    if !store.delete(key.id).await? {
        anyhow::bail!("no such API key {which:?} (see `patronus api-key list`)");
    }
    println!(
        "API key {:?} (id {}) revoked: anything that used it stops working",
        key.name, key.id
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_config::ConfigStore;

    #[tokio::test]
    async fn keys_are_found_by_id_or_name() {
        let s = ApiKeyStore::new(Arc::new(ConfigStore::open_in_memory().await.unwrap()));
        let (a, _) = s
            .create("monitoring", "readonly", None, ACTOR)
            .await
            .unwrap();
        s.create("ci", "operator", Some(30), ACTOR).await.unwrap();
        let all = s.list().await.unwrap();
        assert_eq!(find(&all, "monitoring").map(|k| k.id), Some(a.id));
        assert_eq!(
            find(&all, &a.id.to_string()).map(|k| k.name.as_str()),
            Some("monitoring")
        );
        assert!(find(&all, "nope").is_none());
        assert_eq!(
            all.iter().find(|k| k.name == "ci").unwrap().created_by,
            "cli"
        );
    }
}
