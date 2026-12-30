//! `patronus web-settings`: where the web UI listens, the same settings as the System page
//! (`/api/system/web`). Validation, storing, the firewall's anti-lockout follow-up and the undo
//! are `patronus_config::webui` (one function for the page and this command).

use super::apply::open_store;
use super::output::{print_json, Output};
use patronus_config::webui::{self, WebInput, WebSettings};
use patronus_config::{Applier, ConfigStore};
use std::path::Path;

fn join<T: ToString>(v: &[T]) -> String {
    v.iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The effective settings as (the page's label, value).
fn rows(s: &WebSettings) -> Vec<(&'static str, String)> {
    let generated = || "the generated self-signed one".to_string();
    vec![
        ("HTTPS port", s.https_port.to_string()),
        (
            "HTTP redirect port",
            if s.http_redirect_port == 0 {
                "off".to_string()
            } else {
                format!("{} (only sends the browser to HTTPS)", s.http_redirect_port)
            },
        ),
        (
            "Extra HTTPS ports",
            if s.extra_https_ports.is_empty() {
                "none".to_string()
            } else {
                join(&s.extra_https_ports)
            },
        ),
        ("Listen addresses", join(&s.listen)),
        (
            "TLS certificate file",
            if s.tls_cert.is_empty() {
                generated()
            } else {
                s.tls_cert.clone()
            },
        ),
        (
            "TLS key file",
            if s.tls_key.is_empty() {
                generated()
            } else {
                s.tls_key.clone()
            },
        ),
    ]
}

pub async fn show(db: Option<&Path>, output: Output) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    if output.is_json() {
        // the same shape as GET /api/system/web
        return print_json(&webui::overview(&store).await);
    }
    let s = webui::resolve(Some(&store)).await;
    let saved = webui::stored(&store)
        .await
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .count();
    for (label, v) in rows(&s) {
        println!("{:<22} {v}", format!("{label}:"));
    }
    println!(
        "{:<22} {saved} of {} (`patronus web-settings reset` goes back to the defaults)",
        "Saved settings:",
        webui::KEYS.len()
    );
    Ok(())
}

pub async fn set(db: Option<&Path>, input: WebInput) -> anyhow::Result<()> {
    if input.listen.is_none()
        && input.https_port.is_none()
        && input.http_redirect_port.is_none()
        && input.extra_https_ports.is_none()
        && input.tls_cert.is_none()
        && input.tls_key.is_none()
        && !input.reset
    {
        anyhow::bail!(
            "nothing to set: give at least one of --https-port, --http-redirect-port, \
             --extra-https-ports, --listen, --tls-cert, --tls-key (see `patronus web-settings set --help`)"
        );
    }
    let store = open_store(db).await?;
    let firewall = patronus_firewall::FirewallApplier;
    println!("{}", set_with(&store, Some(&firewall), input).await?);
    Ok(())
}

pub async fn reset(db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let firewall = patronus_firewall::FirewallApplier;
    let input = WebInput {
        reset: true,
        ..Default::default()
    };
    println!("{}", set_with(&store, Some(&firewall), input).await?);
    Ok(())
}

/// What `set` / `reset` do, with the firewall applier given (tests use one that does not touch
/// the system). Returns what changed.
pub async fn set_with(
    store: &ConfigStore,
    firewall: Option<&dyn Applier>,
    input: WebInput,
) -> anyhow::Result<String> {
    let stored_before = webui::stored(store).await;
    let before = webui::resolve(Some(store)).await;
    // the actor of the settings history is the command line, like the page records the account
    patronus_config::settings::ACTOR
        .scope(
            "cli".to_string(),
            webui::change(store, "cli", firewall, &input),
        )
        .await?;
    if webui::stored(store).await == stored_before {
        return Ok("nothing changed: those settings are already saved".into());
    }
    let after = webui::resolve(Some(store)).await;
    let mut out = String::from("saved; the firewall already allows the new ports");
    if before == after {
        out.push_str(" (the web UI answers on the same addresses and ports as before)");
    } else {
        for ((label, was), (_, now)) in rows(&before).iter().zip(rows(&after).iter()) {
            if was != now {
                out.push_str(&format!("\n  {label}: {was} -> {now}"));
            }
        }
        out.push_str(
            "\nThe web UI moves to them when it is restarted (System page: \"Restart web UI now\"); \
             keep your current address working until the new one answers",
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use patronus_config::applier::{ApplyReport, Phase};

    struct Fake(bool);
    #[async_trait::async_trait]
    impl Applier for Fake {
        fn name(&self) -> &'static str {
            "firewall"
        }
        fn phase(&self) -> Phase {
            Phase::Firewall
        }
        async fn apply(&self, _: &ConfigStore) -> patronus_core::Result<ApplyReport> {
            if self.0 {
                Err(patronus_core::Error::Config("nft refused".into()))
            } else {
                Ok(ApplyReport::default())
            }
        }
        async fn render(&self, _: &ConfigStore) -> patronus_core::Result<String> {
            Ok(String::new())
        }
    }

    fn input(https: Option<u16>, redirect: Option<u16>) -> WebInput {
        WebInput {
            https_port: https,
            http_redirect_port: redirect,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn set_validates_stores_says_what_moved_and_reset_goes_back() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        let fw = Fake(false);
        let m = set_with(&s, Some(&fw), input(Some(8443), Some(0)))
            .await
            .unwrap();
        assert!(
            m.contains("HTTPS port") && m.contains("8443") && m.contains("restarted"),
            "{m}"
        );
        let eff = webui::resolve(Some(&s)).await;
        assert_eq!((eff.https_port, eff.http_redirect_port), (8443, 0));
        // the same again changes nothing and says so
        let m = set_with(&s, Some(&fw), input(Some(8443), Some(0)))
            .await
            .unwrap();
        assert!(m.starts_with("nothing changed"), "{m}");
        // a combination that cannot work is refused and nothing is written
        let e = set_with(&s, Some(&fw), input(Some(80), Some(80)))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("must differ"), "{e}");
        assert_eq!(webui::resolve(Some(&s)).await.https_port, 8443);
        let m = set_with(
            &s,
            Some(&fw),
            WebInput {
                reset: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(m.contains("443"), "{m}");
        let eff = webui::resolve(Some(&s)).await;
        assert_eq!(
            (eff.https_port, eff.http_redirect_port),
            (webui::DEFAULT_HTTPS_PORT, webui::DEFAULT_REDIRECT_PORT)
        );
    }

    #[tokio::test]
    async fn a_failed_firewall_apply_puts_the_old_settings_back() {
        let s = ConfigStore::open_in_memory().await.unwrap();
        let e = set_with(&s, Some(&Fake(true)), input(Some(9443), None))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("nft refused"), "{e}");
        assert_eq!(
            webui::resolve(Some(&s)).await.https_port,
            webui::DEFAULT_HTTPS_PORT
        );
    }
}
