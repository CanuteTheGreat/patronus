//! `patronus cert`: the certificate manager from a shell (same code as the
//! web page and `/api/certs`). Private keys are only ever written to a file
//! the caller names, mode 0600; they are never printed.

use crate::areas::cert::{
    AcmeCommands, AcmeProviderCommands, AcmeSettingsCommands, CertCommands, CsrCommands, SignArgs,
};
use patronus_network::{acme, acme_dns, certmgr};
use serde_json::json;
use std::path::PathBuf;

pub async fn run(action: CertCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = std::sync::Arc::new(super::apply::open_store(db.as_deref()).await?);
    let r = run_with(action, &store).await;
    // The web page hands what the certificate code recorded (issued, revoked, expiring ...) to the notifier;
    // the command line does the same, so both sides tell the admin's hooks the same things.
    #[cfg(any(feature = "web", feature = "web-multicall"))]
    patronus_web::state::certs::flush_events_cli(&store).await;
    r
}

async fn run_with(
    action: CertCommands,
    store: &std::sync::Arc<patronus_config::ConfigStore>,
) -> anyhow::Result<()> {
    let store = store.clone();
    match action {
        CertCommands::List => {
            for c in certmgr::list_cas(&store).await? {
                println!(
                    "ca    {:<24} {:<12} {:>5} days  {}",
                    c.name, c.kind, c.days_left, c.status
                );
            }
            for c in certmgr::list_certs(&store).await? {
                let used = if c.used_for.is_empty() {
                    "-".into()
                } else {
                    c.used_for.join(",")
                };
                println!(
                    "cert  {:<24} {:<12} {:>5} days  {:<9} used for {}",
                    c.name, c.source, c.days_left, c.status, used
                );
            }
        }
        CertCommands::CaCreate {
            name,
            kind,
            parent,
            key_type,
            days,
        } => {
            let c = certmgr::create_ca(
                &store,
                certmgr::CaInput {
                    name,
                    kind,
                    parent: parent.unwrap_or_default(),
                    key_type: key_type.unwrap_or_default(),
                    days,
                    ..Default::default()
                },
            )
            .await?;
            println!("created CA {} ({} days)", c.name, c.days_left);
        }
        CertCommands::Issue {
            name,
            ca,
            cn,
            san,
            usage,
            key_type,
            days,
        } => {
            let c = certmgr::issue_cert(
                &store,
                certmgr::IssueInput {
                    name,
                    ca,
                    cn: cn.unwrap_or_default(),
                    sans: san,
                    usage,
                    key_type: key_type.unwrap_or_default(),
                    days,
                    ..Default::default()
                },
            )
            .await?;
            println!("issued {} ({} days)", c.name, c.days_left);
        }
        CertCommands::Export {
            id,
            ca,
            format,
            out,
            password_env,
        } => {
            let password = match password_env {
                Some(v) => std::env::var(&v).map_err(|_| anyhow::anyhow!("{v} is not set"))?,
                None => String::new(),
            };
            let i = certmgr::ExportInput { format, password };
            let x = if ca {
                certmgr::export_ca(&store, &id, &i).await?
            } else {
                certmgr::export_cert(&store, &id, &i).await?
            };
            write_private(&out, &x.bytes)?;
            println!("wrote {} ({} bytes)", out.display(), x.bytes.len());
        }
        CertCommands::Revoke { id, reason } => {
            let c = certmgr::revoke(&store, &id, &reason).await?;
            println!("revoked {}; the CRL is updated", c.name);
        }
        CertCommands::Crl { ca } => print!("{}", certmgr::crl_pem(&store, &ca).await?),
        CertCommands::Check => {
            let ev = certmgr::check_expiry(&store).await?;
            if ev.is_empty() {
                println!("nothing new to report");
            }
            for (kind, name, severity, detail) in ev {
                println!("{kind}: {name} ({severity}) {detail}");
            }
        }
        CertCommands::CaCert { ca } => {
            let x = certmgr::export_ca(&store, &ca, &certmgr::ExportInput::default()).await?;
            print!("{}", String::from_utf8_lossy(&x.bytes));
        }
        CertCommands::Csr { action } => match action {
            CsrCommands::Create {
                name,
                cn,
                san,
                usage,
                key_type,
                org,
            } => {
                let (c, pem) = certmgr::create_csr(
                    &store,
                    certmgr::CsrInput {
                        name,
                        cn: cn.unwrap_or_default(),
                        sans: san,
                        usage,
                        key_type: key_type.unwrap_or_default(),
                        org: org.unwrap_or_default(),
                    },
                )
                .await?;
                eprintln!(
                    "created request {} (the key stays on this router); the request follows:",
                    c.name
                );
                print!("{pem}");
            }
            CsrCommands::Pem { id } => print!("{}", certmgr::csr_pem(&store, &id).await?),
            CsrCommands::Sign { id, args } => sign(&store, id, String::new(), args).await?,
            CsrCommands::Complete {
                id,
                cert_file,
                chain_file,
            } => {
                let cert = read_text(&cert_file)?;
                let chain = chain_file
                    .map(|f| read_text(&f))
                    .transpose()?
                    .unwrap_or_default();
                let c = certmgr::complete_csr(&store, &id, &cert, &chain).await?;
                println!(
                    "stored certificate {} for the request ({} days)",
                    c.name, c.days_left
                );
            }
        },
        CertCommands::Sign { csr_file, args } => {
            sign(&store, String::new(), read_text(&csr_file)?, args).await?
        }
        CertCommands::Import {
            name,
            pem_file,
            key_file,
            key_password_file,
            pkcs12_file,
            password_file,
            kind,
        } => {
            use base64::Engine;
            let secret = |f: Option<PathBuf>, what: &str| -> anyhow::Result<String> {
                f.map(|f| super::secret::read_secret(what, Some(&f), false))
                    .transpose()
                    .map(Option::unwrap_or_default)
            };
            let r = certmgr::import(
                &store,
                certmgr::ImportInput {
                    name: name.clone(),
                    pem: pem_file
                        .map(|f| read_text(&f))
                        .transpose()?
                        .unwrap_or_default(),
                    key_pem: key_file
                        .map(|f| read_text(&f))
                        .transpose()?
                        .unwrap_or_default(),
                    key_password: secret(key_password_file, "key passphrase")?,
                    pkcs12_base64: match pkcs12_file {
                        Some(f) => base64::engine::general_purpose::STANDARD
                            .encode(std::fs::read(&f).map_err(|e| {
                                anyhow::anyhow!("cannot read {}: {e}", f.display())
                            })?),
                        None => String::new(),
                    },
                    password: secret(password_file, "PKCS#12 password")?,
                    kind,
                },
            )
            .await?;
            match (&r.ca, &r.certificate) {
                (Some(ca), _) => println!("imported authority {}", ca.name),
                (None, Some(c)) => {
                    println!("imported certificate {} ({} days)", c.name, c.days_left)
                }
                _ => println!("imported {name}"),
            }
            for c in &r.chain_cas {
                println!("added trusted authority {}", c.name);
            }
        }
        CertCommands::UseSet { target, cert, ca } => {
            let t = super::certapply::targets(&store).await?;
            let r = patronus_network::cert_apply::set_use(&store, &t, "cli", &target, &cert, &ca)
                .await?;
            println!(
                "{target} now uses {cert}: {}",
                r["applied"].as_str().unwrap_or("applied")
            );
        }
        CertCommands::UseList { output } => {
            let uses = certmgr::list_uses(&store).await?;
            if output == "json" {
                println!(
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"uses": uses, "targets": certmgr::USE_TARGETS})
                    )?
                );
            } else if uses.is_empty() {
                println!(
                    "no service uses a managed certificate yet (places: {})",
                    certmgr::USE_TARGETS.join(", ")
                );
            }
            if output != "json" {
                for u in &uses {
                    println!(
                        "{:<20} certificate {}  authority {}",
                        u["target"].as_str().unwrap_or("-"),
                        u["cert_id"],
                        u["ca_id"]
                    );
                }
            }
        }
        CertCommands::Settings {
            warn_days,
            crl_base_url,
        } => {
            let (w0, c0) = (
                certmgr::warn_days(&store).await,
                certmgr::crl_base(&store).await,
            );
            certmgr::save_settings(&store, warn_days, crl_base_url.as_deref()).await?;
            let (w1, c1) = (
                certmgr::warn_days(&store).await,
                certmgr::crl_base(&store).await,
            );
            if (w0, &c0) == (w1, &c1) {
                println!("already like that: warn {w1} days before expiry, revocation list address {c1:?}");
            } else {
                println!(
                    "changed: warn days {w0} -> {w1}, revocation list address {c0:?} -> {c1:?}"
                );
            }
        }
        CertCommands::Acme { action } => match action {
            AcmeCommands::Order(o) => super::certapply::acme_order(o, &store).await?,
            AcmeCommands::Settings { action } => match action {
                AcmeSettingsCommands::Show { output } => {
                    let v = serde_json::to_value(acme::settings(&store).await?)?;
                    if output == "json" {
                        println!("{}", serde_json::to_string_pretty(&v)?);
                    } else if let Some(m) = v.as_object() {
                        for (k, x) in m {
                            println!(
                                "{k:<20} {}",
                                x.as_str()
                                    .map(String::from)
                                    .unwrap_or_else(|| x.to_string())
                            );
                        }
                    }
                }
                AcmeSettingsCommands::Set {
                    directory,
                    email,
                    ca_file,
                    renew_days,
                    dns_wait_secs,
                    dns_check_server,
                    eab_kid,
                    eab_hmac_file,
                } => {
                    let before = serde_json::to_value(acme::settings(&store).await?)?;
                    let after = acme::save_settings(
                        &store,
                        &acme::SettingsInput {
                            directory,
                            email,
                            ca_file,
                            renew_days,
                            dns_wait_secs,
                            dns_check_server,
                            eab_kid,
                            eab_hmac: eab_hmac_file
                                .map(|f| {
                                    super::secret::read_secret(
                                        "external account key",
                                        Some(&f),
                                        false,
                                    )
                                })
                                .transpose()?,
                            ..Default::default()
                        },
                    )
                    .await?;
                    print!(
                        "{}",
                        super::lanops::settings_report(
                            "public authority settings",
                            &before,
                            &serde_json::to_value(after)?
                        )
                    );
                }
            },
            AcmeCommands::Provider { action } => match action {
                AcmeProviderCommands::List { output } => {
                    let v = acme::list_providers(&store).await?;
                    if output == "json" {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(
                                &json!({"providers": v, "kinds": acme_dns::KINDS})
                            )?
                        );
                    } else if v.is_empty() {
                        println!("no DNS providers (add one with `patronus cert acme provider set NAME --kind KIND`)");
                    }
                    if output != "json" {
                        for p in &v {
                            println!(
                                "{:<20} {:<14} secret {}",
                                p["name"].as_str().unwrap_or("-"),
                                p["kind"].as_str().unwrap_or("-"),
                                if p["secret_set"] == json!(true) {
                                    "stored"
                                } else {
                                    "not set"
                                }
                            );
                        }
                    }
                }
                AcmeProviderCommands::Set {
                    name,
                    kind,
                    config,
                    secret_file,
                } => {
                    let config = match config {
                        Some(c) => serde_json::from_str(&c)
                            .map_err(|e| anyhow::anyhow!("--config is not valid JSON ({e}); give an object such as {{\"zone\":\"example.com\"}}"))?,
                        None => serde_json::Value::Null,
                    };
                    let secret = secret_file
                        .map(|f| super::secret::read_secret("provider secret", Some(&f), false))
                        .transpose()?;
                    acme::save_provider(
                        &store,
                        acme::ProviderInput {
                            name: name.clone(),
                            kind: kind.clone(),
                            config,
                            secret,
                        },
                    )
                    .await?;
                    println!("saved DNS provider {name} ({kind})");
                }
            },
        },
    }
    Ok(())
}

fn write_private(path: &std::path::Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    Ok(())
}

fn read_text(f: &std::path::Path) -> anyhow::Result<String> {
    std::fs::read_to_string(f).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", f.display()))
}

/// Sign a stored request (`csr` = its name) or an outside one (`csr_pem`).
async fn sign(
    store: &patronus_config::ConfigStore,
    csr: String,
    csr_pem: String,
    a: SignArgs,
) -> anyhow::Result<()> {
    let c = certmgr::sign_csr(
        store,
        certmgr::SignInput {
            name: a.name.unwrap_or_default(),
            ca: a.ca,
            csr_pem,
            csr,
            usage: a.usage,
            days: a.days,
            sans: a.san,
        },
    )
    .await?;
    println!(
        "signed certificate {} with {} ({} days)",
        c.name,
        c.ca_name.unwrap_or_default(),
        c.days_left
    );
    Ok(())
}
