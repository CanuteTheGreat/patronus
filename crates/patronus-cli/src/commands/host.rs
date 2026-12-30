//! `patronus host`: host name, DNS domain and time zone, the same settings as the System page
//! (`/api/system/general`). Validation, storing, applying and the undo on a failed apply are
//! `patronus_network::general` (one function for the web page and this command).

use super::apply::open_store;
use super::output::{print_json, Output};
use patronus_config::{Applier, ConfigStore};
use patronus_network::general::{self, GeneralInput, GeneralSettings};
use std::path::Path;

fn shown(v: &Option<String>) -> String {
    v.clone()
        .unwrap_or_else(|| "not set (the system keeps its own value)".into())
}

pub async fn show(db: Option<&Path>, output: Output) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let s = general::settings(&store)
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if output.is_json() {
        // the same shape as GET /api/system/general
        return print_json(&serde_json::json!({ "settings": s }));
    }
    println!("Host name:  {}", shown(&s.hostname));
    println!("DNS domain: {}", shown(&s.domain));
    println!("Time zone:  {}", shown(&s.timezone));
    Ok(())
}

pub async fn set(
    db: Option<&Path>,
    name: Option<String>,
    domain: Option<String>,
    timezone: Option<String>,
) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let applier = general::GeneralApplier::default();
    let msg = set_with(
        &store,
        &[&applier],
        GeneralInput {
            hostname: name,
            domain,
            timezone,
        },
    )
    .await?;
    println!("{msg}");
    Ok(())
}

/// What `host set` does, with the appliers given (tests use ones that do not touch the system).
pub async fn set_with(
    store: &ConfigStore,
    appliers: &[&dyn Applier],
    input: GeneralInput,
) -> anyhow::Result<String> {
    if input.hostname.is_none() && input.domain.is_none() && input.timezone.is_none() {
        anyhow::bail!(
            "nothing to set: give --name, --domain and/or --timezone (see `patronus host set --help`)"
        );
    }
    let map = |e: patronus_core::Error| anyhow::anyhow!("{e}");
    let before = general::settings(store).await.map_err(map)?;
    // what the stored values will be: the same checks as the web page, so a bad value fails here
    // with the same words and nothing is written
    let mut want = before.clone();
    if let Some(h) = &input.hostname {
        want.hostname = Some(general::check_hostname(h).map_err(map)?);
    }
    if let Some(d) = &input.domain {
        let d = d.trim().trim_end_matches('.');
        want.domain = if d.is_empty() {
            None
        } else {
            Some(patronus_network::lan::check_dns_name("DNS domain", d).map_err(map)?)
        };
    }
    if let Some(t) = &input.timezone {
        want.timezone = Some(general::check_timezone(t).map_err(map)?);
    }
    if want == before {
        return Ok("nothing changed: those values are already set".into());
    }
    general::change(store, "cli", appliers, &input).await?;
    let after = general::settings(store).await.map_err(map)?;
    Ok(changes(&before, &after))
}

fn changes(before: &GeneralSettings, after: &GeneralSettings) -> String {
    let mut out = Vec::new();
    for (what, b, a) in [
        ("host name", &before.hostname, &after.hostname),
        ("DNS domain", &before.domain, &after.domain),
        ("time zone", &before.timezone, &after.timezone),
    ] {
        if b != a {
            out.push(format!(
                "{what}: {} -> {}",
                b.as_deref().unwrap_or("not set"),
                a.as_deref().unwrap_or("none")
            ));
        }
    }
    if out.is_empty() {
        "nothing changed: those values are already set".into()
    } else {
        format!("saved and applied: {}", out.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_config::applier::{ApplyReport, Phase};

    struct Fake(bool);
    #[async_trait::async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "general"
        }
        fn phase(&self) -> Phase {
            Phase::Services
        }
        async fn apply(&self, _: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            if self.0 {
                Err(patronus_core::Error::Config(
                    "cannot write /etc/hostname".into(),
                ))
            } else {
                Ok(ApplyReport::default())
            }
        }
        async fn render(&self, _: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
    }

    fn input(h: Option<&str>, d: Option<&str>, t: Option<&str>) -> GeneralInput {
        GeneralInput {
            hostname: h.map(Into::into),
            domain: d.map(Into::into),
            timezone: t.map(Into::into),
        }
    }

    #[tokio::test]
    async fn set_stores_says_what_changed_and_is_idempotent() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        let ok = Fake(false);
        let m = set_with(
            &s,
            &[&ok],
            input(Some("GW1"), Some("example.org"), Some("Europe/Berlin")),
        )
        .await
        .unwrap();
        assert!(
            m.contains("host name: not set -> gw1") && m.contains("time zone"),
            "{m}"
        );
        let st = general::settings(&s).await.unwrap();
        assert_eq!(st.hostname.as_deref(), Some("gw1"));
        assert_eq!(st.domain.as_deref(), Some("example.org"));
        let m = set_with(&s, &[&ok], input(Some("gw1"), None, Some("Europe/Berlin")))
            .await
            .unwrap();
        assert!(m.starts_with("nothing changed"), "{m}");
        // an empty domain clears it
        let m = set_with(&s, &[&ok], input(None, Some(""), None))
            .await
            .unwrap();
        assert!(m.contains("DNS domain: example.org -> none"), "{m}");
        assert_eq!(general::settings(&s).await.unwrap().domain, None);
    }

    #[tokio::test]
    async fn bad_values_and_a_failed_apply_change_nothing() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        let ok = Fake(false);
        for bad in [
            input(Some("a.b"), None, None),
            input(None, None, Some("../x")),
        ] {
            let e = set_with(&s, &[&ok], bad).await.unwrap_err().to_string();
            assert!(
                e.contains("Invalid") || e.contains("host name") || e.contains("time zone"),
                "{e}"
            );
        }
        let e = set_with(&s, &[&Fake(true)], input(Some("gw2"), None, None))
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("cannot write"), "{e}");
        assert_eq!(
            general::settings(&s).await.unwrap(),
            GeneralSettings::default()
        );
        assert!(set_with(&s, &[&ok], input(None, None, None)).await.is_err());
    }
}
