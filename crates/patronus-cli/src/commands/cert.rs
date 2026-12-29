//! `patronus cert`: the certificate manager from a shell (same code as the
//! web page and `/api/certs`). Private keys are only ever written to a file
//! the caller names, mode 0600; they are never printed.

use crate::areas::cert::CertCommands;
use patronus_network::certmgr;
use std::path::PathBuf;

pub async fn run(action: CertCommands, db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = super::apply::open_store(db.as_deref()).await?;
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
