//! Web accounts (`web_users`, lane H): the roles, the name and password rules and the
//! store operations that `patronus-web` (System page, `/api/system/users*`) and
//! `patronus users` share. One source: the web handlers and the command line call the
//! same functions, so a rule (allowed roles, password length, "the last enabled admin
//! stays") cannot differ between them.
//!
//! Login, sessions and the second factor stay in `patronus-web`; this module only owns
//! what an account *is* and how its row is written.

use crate::store::ConfigStore;
use patronus_secrets::crypto::hash_password;
use serde::{Deserialize, Serialize};
use sqlx::Row;

/// `web_users.password_hash` of an account whose password lives on an
/// external server: not a PHC string, so no local password ever verifies.
pub const EXTERNAL_PREFIX: &str = "!external:";
/// Marks the row of a system (PAM/shadow) user: it has no password here, the
/// system's password is the only one.
pub const SYSTEM_PREFIX: &str = "!system:";

/// Role names as stored and as the command line / API spell them.
pub const ROLE_NAMES: &[&str] = &["admin", "operator", "readonly"];

/// The role of an account created without one (the least it can do).
pub const DEFAULT_ROLE: &str = ROLE_NAMES[2];

/// (value, label) of every role, for the page's selects and the command line's help.
pub fn role_options() -> Vec<(&'static str, &'static str)> {
    ROLE_NAMES
        .iter()
        .map(|n| (*n, UserRole::parse(n).map_or(*n, |r| r.label())))
        .collect()
}

/// Roles of web accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserRole {
    Admin,
    Operator,
    ReadOnly,
}

impl UserRole {
    pub fn can_modify(&self) -> bool {
        matches!(self, UserRole::Admin | UserRole::Operator)
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, UserRole::Admin)
    }

    /// The stored form (`admin`, `operator`, `readonly`); one of [`ROLE_NAMES`].
    pub fn as_str(&self) -> &'static str {
        match self {
            UserRole::Admin => ROLE_NAMES[0],
            UserRole::Operator => ROLE_NAMES[1],
            UserRole::ReadOnly => ROLE_NAMES[2],
        }
    }

    /// For display (`read-only`).
    pub fn label(&self) -> &'static str {
        match self {
            UserRole::ReadOnly => "read-only",
            r => r.as_str(),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(UserRole::Admin),
            "operator" => Some(UserRole::Operator),
            "readonly" | "read-only" | "read_only" => Some(UserRole::ReadOnly),
            _ => None,
        }
    }

    /// Parse or fail with the allowed values ("Invalid ..." is a 400 in the web API).
    pub fn parse_checked(s: &str) -> anyhow::Result<Self> {
        Self::parse(s).ok_or_else(|| {
            anyhow::anyhow!(
                "Invalid role {s:?}: {} or {}",
                ROLE_NAMES[..ROLE_NAMES.len() - 1].join(", "),
                ROLE_NAMES[ROLE_NAMES.len() - 1]
            )
        })
    }
}

/// Minimum accepted password length (every account).
pub const MIN_ADMIN_PASSWORD_LEN: usize = 12;
/// Passwords that shipped as defaults or are trivially guessable.
const KNOWN_DEFAULT_PASSWORDS: &[&str] = &[
    "admin",
    "operator",
    "password",
    "patronus",
    "changeme",
    "change-me",
    "admin123",
    "administrator",
    "pfsense",
    "opnsense",
    "123456789012",
];

/// Reject publicly known / short admin passwords.
pub fn check_admin_password(pw: &str) -> Result<(), String> {
    let lower = pw.to_ascii_lowercase();
    if KNOWN_DEFAULT_PASSWORDS.contains(&lower.as_str()) {
        return Err("admin password is a publicly known default".to_string());
    }
    if pw.chars().count() < MIN_ADMIN_PASSWORD_LEN {
        return Err(format!(
            "admin password must be at least {} characters",
            MIN_ADMIN_PASSWORD_LEN
        ));
    }
    Ok(())
}

/// The same policy for every account ("Invalid ..." -> HTTP 400).
pub fn check_password(pw: &str) -> anyhow::Result<()> {
    check_admin_password(pw).map_err(|e| anyhow::anyhow!("Invalid {}", e.replacen("admin ", "", 1)))
}

/// 1-32 of `[a-z0-9._-]`, starting with a letter or digit.
pub fn check_username(u: &str) -> anyhow::Result<String> {
    let u = u.trim().to_ascii_lowercase();
    let ok = !u.is_empty()
        && u.len() <= 32
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && u.chars().next().is_some_and(|c| c.is_ascii_alphanumeric());
    if ok {
        Ok(u)
    } else {
        Err(anyhow::anyhow!(
            "Invalid username {u:?}: 1-32 letters, digits, '.', '_' or '-'"
        ))
    }
}

fn now_ts() -> i64 {
    chrono::Utc::now().timestamp()
}

fn pool(store: &ConfigStore) -> anyhow::Result<&sqlx::SqlitePool> {
    store.pool().map_err(|e| anyhow::anyhow!("{e}"))
}

fn role_name<S: serde::Serializer>(r: &UserRole, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(r.as_str())
}

/// The columns of an account the shared operations need. `role` serializes as its stored
/// spelling (`admin`, `operator`, `readonly`: the one `patronus users` takes).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Account {
    pub id: i64,
    pub username: String,
    #[serde(serialize_with = "role_name")]
    pub role: UserRole,
    pub enabled: bool,
    pub two_factor: bool,
    /// Signs in through the system (PAM/shadow) or an external server: no local password.
    pub passwordless: bool,
    /// Name of its RBAC group, if any.
    pub group: Option<String>,
}

const ACCOUNT_SQL: &str = "SELECT u.id, u.username, u.role, u.enabled, u.totp_secret IS NOT NULL, \
     u.password_hash, g.name FROM web_users u \
     LEFT JOIN rbac_members m ON m.user_id = u.id LEFT JOIN rbac_groups g ON g.id = m.group_id";

fn account(r: &sqlx::sqlite::SqliteRow) -> Account {
    let hash: String = r.get(5);
    Account {
        id: r.get(0),
        username: r.get(1),
        role: UserRole::parse(&r.get::<String, _>(2)).unwrap_or(UserRole::ReadOnly),
        enabled: r.get::<i64, _>(3) != 0,
        two_factor: r.get::<bool, _>(4),
        passwordless: hash.starts_with(SYSTEM_PREFIX) || hash.starts_with(EXTERNAL_PREFIX),
        group: r.get(6),
    }
}

/// Every account, by id.
pub async fn list(store: &ConfigStore) -> anyhow::Result<Vec<Account>> {
    let q = format!("{ACCOUNT_SQL} ORDER BY u.id");
    Ok(sqlx::query(sqlx::AssertSqlSafe(q))
        .fetch_all(pool(store)?)
        .await?
        .iter()
        .map(account)
        .collect())
}

/// The account called `name` (case-insensitive, like login).
pub async fn find(store: &ConfigStore, name: &str) -> anyhow::Result<Option<Account>> {
    let q = format!("{ACCOUNT_SQL} WHERE u.username = ?");
    Ok(sqlx::query(sqlx::AssertSqlSafe(q))
        .bind(name.trim().to_ascii_lowercase())
        .fetch_optional(pool(store)?)
        .await?
        .as_ref()
        .map(account))
}

/// The account with this id.
pub async fn find_by_id(store: &ConfigStore, id: i64) -> anyhow::Result<Option<Account>> {
    let q = format!("{ACCOUNT_SQL} WHERE u.id = ?");
    Ok(sqlx::query(sqlx::AssertSqlSafe(q))
        .bind(id)
        .fetch_optional(pool(store)?)
        .await?
        .as_ref()
        .map(account))
}

/// Write a new enabled account; no policy check (callers check), the password is hashed here.
pub async fn insert(
    store: &ConfigStore,
    username: &str,
    password: &str,
    role: UserRole,
) -> anyhow::Result<i64> {
    let hash = hash_password(password)?;
    let r = sqlx::query(
        "INSERT INTO web_users (username, password_hash, role, enabled, created_at, updated_at)
         VALUES (?, ?, ?, 1, ?, ?)",
    )
    .bind(username)
    .bind(hash)
    .bind(role.as_str())
    .bind(now_ts())
    .bind(now_ts())
    .execute(pool(store)?)
    .await
    .map_err(|e| {
        if e.to_string().contains("UNIQUE") {
            anyhow::anyhow!("Invalid username: {username} already exists")
        } else {
            anyhow::anyhow!("store: {e}")
        }
    })?;
    Ok(r.last_insert_rowid())
}

/// Create an account: username and password policy checked.
pub async fn create(
    store: &ConfigStore,
    username: &str,
    password: &str,
    role: UserRole,
) -> anyhow::Result<i64> {
    let username = check_username(username)?;
    check_password(password)?;
    insert(store, &username, password, role).await
}

/// Set a password (no policy check: callers check). A system account's password is changed
/// on the system.
pub async fn set_password(
    store: &ConfigStore,
    username: &str,
    new_password: &str,
) -> anyhow::Result<()> {
    if find(store, username).await?.is_some_and(|a| a.passwordless) {
        anyhow::bail!("a system account's password is changed on the system (passwd)");
    }
    let hash = hash_password(new_password)?;
    let r =
        sqlx::query("UPDATE web_users SET password_hash = ?, updated_at = ? WHERE username = ?")
            .bind(hash)
            .bind(now_ts())
            .bind(username)
            .execute(pool(store)?)
            .await?;
    if r.rows_affected() == 0 {
        anyhow::bail!("User not found");
    }
    Ok(())
}

async fn enabled_admins_except(store: &ConfigStore, id: i64) -> anyhow::Result<i64> {
    Ok(sqlx::query(
        "SELECT COUNT(*) FROM web_users WHERE role = 'admin' AND enabled = 1 AND id != ?",
    )
    .bind(id)
    .fetch_one(pool(store)?)
    .await?
    .get(0))
}

/// What [`update`] may change (`None` = keep).
#[derive(Debug, Default, Clone)]
pub struct Change {
    pub role: Option<UserRole>,
    pub enabled: Option<bool>,
    pub password: Option<String>,
}

/// Change role / enabled / password of account `id`. The last enabled admin cannot be demoted
/// or disabled. Returns the account as it is now.
pub async fn update(store: &ConfigStore, id: i64, ch: &Change) -> anyhow::Result<Account> {
    let cur = find_by_id(store, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no such user {id}"))?;
    let role = ch.role.unwrap_or(cur.role);
    let enabled = ch.enabled.unwrap_or(cur.enabled);
    if cur.role == UserRole::Admin
        && cur.enabled
        && (role != UserRole::Admin || !enabled)
        && enabled_admins_except(store, id).await? == 0
    {
        anyhow::bail!("Invalid change: at least one enabled admin account must remain");
    }
    if let Some(pw) = &ch.password {
        check_password(pw)?;
        set_password(store, &cur.username, pw).await?;
    }
    sqlx::query("UPDATE web_users SET role = ?, enabled = ?, updated_at = ? WHERE id = ?")
        .bind(role.as_str())
        .bind(enabled as i64)
        .bind(now_ts())
        .bind(id)
        .execute(pool(store)?)
        .await?;
    find_by_id(store, id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no such user {id}"))
}

/// Delete account `id` (never the last enabled admin); `false` = there was none.
pub async fn delete(store: &ConfigStore, id: i64) -> anyhow::Result<bool> {
    let Some(cur) = find_by_id(store, id).await? else {
        return Ok(false);
    };
    if cur.role == UserRole::Admin && cur.enabled && enabled_admins_except(store, id).await? == 0 {
        anyhow::bail!("Invalid change: at least one enabled admin account must remain");
    }
    sqlx::query("DELETE FROM web_users WHERE id = ?")
        .bind(id)
        .execute(pool(store)?)
        .await?;
    Ok(true)
}

/// The id of the RBAC group called `name`.
pub async fn group_id(store: &ConfigStore, name: &str) -> anyhow::Result<Option<i64>> {
    Ok(
        sqlx::query_scalar("SELECT id FROM rbac_groups WHERE name = ?")
            .bind(name.trim())
            .fetch_optional(pool(store)?)
            .await?,
    )
}

/// Names of the RBAC groups.
pub async fn group_names(store: &ConfigStore) -> anyhow::Result<Vec<String>> {
    Ok(
        sqlx::query_scalar("SELECT name FROM rbac_groups ORDER BY name")
            .fetch_all(pool(store)?)
            .await?,
    )
}

/// Put an account in a group (or take it out with `None`).
pub async fn set_member(
    store: &ConfigStore,
    user_id: i64,
    group: Option<i64>,
) -> anyhow::Result<()> {
    let pool = pool(store)?;
    match group {
        None => {
            sqlx::query("DELETE FROM rbac_members WHERE user_id = ?")
                .bind(user_id)
                .execute(pool)
                .await?;
        }
        Some(gid) => {
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM rbac_groups WHERE id = ?")
                .bind(gid)
                .fetch_one(pool)
                .await?;
            if n == 0 {
                anyhow::bail!("no such group");
            }
            sqlx::query(
                "INSERT INTO rbac_members (user_id, group_id) VALUES (?, ?) \
                         ON CONFLICT(user_id) DO UPDATE SET group_id = excluded.group_id",
            )
            .bind(user_id)
            .bind(gid)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> ConfigStore {
        ConfigStore::open_in_memory().await.unwrap()
    }

    #[test]
    fn roles_spell_the_same_everywhere() {
        for n in ROLE_NAMES {
            assert_eq!(UserRole::parse(n).unwrap().as_str(), *n);
        }
        assert_eq!(UserRole::parse("Read-Only"), Some(UserRole::ReadOnly));
        assert_eq!(UserRole::parse("Admin"), Some(UserRole::Admin));
        assert_eq!(
            UserRole::parse_checked("root").unwrap_err().to_string(),
            "Invalid role \"root\": admin, operator or readonly"
        );
    }

    #[tokio::test]
    async fn accounts_are_created_changed_and_the_last_admin_stays() {
        let s = store().await;
        let id = create(&s, " Alice ", "a-long-enough-pw", UserRole::Admin)
            .await
            .unwrap();
        assert!(create(&s, "alice", "a-long-enough-pw", UserRole::Admin)
            .await
            .unwrap_err()
            .to_string()
            .contains("already exists"));
        assert!(create(&s, "bob", "short", UserRole::Operator)
            .await
            .is_err());
        assert!(
            create(&s, "bad name", "a-long-enough-pw", UserRole::Operator)
                .await
                .is_err()
        );
        let a = find(&s, "ALICE").await.unwrap().unwrap();
        assert_eq!((a.id, a.role, a.enabled), (id, UserRole::Admin, true));
        // the last enabled admin cannot go
        let e = update(
            &s,
            id,
            &Change {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(e.to_string().starts_with("Invalid change"), "{e}");
        assert!(delete(&s, id).await.is_err());
        let bob = create(&s, "bob", "a-long-enough-pw", UserRole::Admin)
            .await
            .unwrap();
        let a = update(
            &s,
            id,
            &Change {
                role: Some(UserRole::ReadOnly),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(a.role, UserRole::ReadOnly);
        assert!(delete(&s, id).await.unwrap());
        assert!(!delete(&s, id).await.unwrap());
        assert!(delete(&s, bob).await.is_err());
        assert_eq!(list(&s).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn group_membership_is_set_and_cleared() {
        let s = store().await;
        let id = create(&s, "carol", "a-long-enough-pw", UserRole::Operator)
            .await
            .unwrap();
        sqlx::query("INSERT INTO rbac_groups (name, description, privileges, created_at) VALUES ('vpn', '', '{}', 0)")
            .execute(s.pool().unwrap())
            .await
            .unwrap();
        let gid = group_id(&s, "vpn").await.unwrap().unwrap();
        set_member(&s, id, Some(gid)).await.unwrap();
        assert_eq!(
            find_by_id(&s, id).await.unwrap().unwrap().group.as_deref(),
            Some("vpn")
        );
        assert!(set_member(&s, id, Some(gid + 99)).await.is_err());
        set_member(&s, id, None).await.unwrap();
        assert_eq!(find_by_id(&s, id).await.unwrap().unwrap().group, None);
    }
}
