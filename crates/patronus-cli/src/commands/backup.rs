//! `patronus backup ...` and `patronus factory-reset`: what the System page does with backup files, remote
//! copies and the factory reset, over `patronus_web::state` (the code the page's routes call).

use super::{netout, secret, websys};
use crate::areas::backup::{BackupCommands, TargetCommands};
use patronus_web::backup_remote::TargetInput;
use serde_json::json;
use std::path::{Path, PathBuf};

/// A backup holds password hashes and VPN keys: the copy is private to its owner, and never replaces a file.
fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow::anyhow!("{} exists already: give another --out", path.display())
            } else {
                anyhow::anyhow!("cannot write {}: {e}", path.display())
            }
        })?;
    f.write_all(bytes)?;
    Ok(())
}

fn no_such(name: &str) -> anyhow::Error {
    anyhow::anyhow!("no such backup {name}; see `patronus backup list`")
}

/// What the page says after a restore, plus what a shell cannot do for the web sessions.
fn report_restore(name: &str, lines: &[String], doc: &serde_json::Value) {
    println!("Restored {name}");
    for l in lines {
        println!("  {l}");
    }
    println!(
        "The settings you left were saved as a new version; see `patronus config generations`."
    );
    if patronus_web::state::system::restores_accounts(doc) {
        println!(
            "The web accounts were replaced. A browser that is already signed in keeps its session until it ends; \
             restart the web service to end every session."
        );
    }
}

pub async fn run(action: BackupCommands, db: Option<&Path>) -> anyhow::Result<()> {
    let st = websys::open(db).await?;
    match action {
        BackupCommands::List { output } => {
            let list = st.system.list_backups().await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&serde_json::to_value(&list)?)?);
            } else if list.is_empty() {
                println!("No backup files yet. `patronus backup create` makes one.");
            } else {
                for b in list {
                    println!(
                        "{:<44} {:<20} {:>9}{}",
                        b.name,
                        b.created_at,
                        b.size,
                        if b.is_valid {
                            ""
                        } else {
                            "  not a valid backup"
                        }
                    );
                }
            }
        }
        BackupCommands::Create => {
            let b = st.system.create_backup(&st.config_store).await?;
            println!("Backup made: {}", b.name);
        }
        BackupCommands::Download { name, out } => {
            let bytes = st
                .system
                .read_backup(&name)
                .await?
                .ok_or_else(|| no_such(&name))?;
            let out = out.unwrap_or_else(|| PathBuf::from(&name));
            write_private(&out, &bytes)?;
            println!(
                "Copied {name} to {} ({} bytes). It holds password hashes and VPN keys: keep it somewhere you trust.",
                out.display(),
                bytes.len()
            );
        }
        BackupCommands::Delete { name } => {
            if !st.system.delete_backup(&name).await? {
                return Err(no_such(&name));
            }
            println!("Deleted {name}");
        }
        BackupCommands::Restore { name } => {
            let doc = st
                .system
                .backup_doc(&name)
                .await?
                .ok_or_else(|| no_such(&name))?;
            let lines = st
                .system
                .restore_as(&st.config_store, &doc, &name, "cli", "import")
                .await?;
            report_restore(&name, &lines, &doc);
        }
        BackupCommands::RestoreFile {
            file,
            passphrase_file,
        } => {
            let bytes = std::fs::read(&file)
                .map_err(|e| anyhow::anyhow!("cannot read {}: {e}", file.display()))?;
            let phrase = match (
                &passphrase_file,
                patronus_web::backup_remote::is_encrypted(&bytes),
            ) {
                (Some(f), _) => Some(secret::read_secret("passphrase", Some(f), false)?),
                (None, true) => Some(secret::read_secret("passphrase of the copy", None, false)?),
                (None, false) => None,
            };
            let (b, doc, lines) = st
                .system
                .restore_upload(&st.config_store, &bytes, phrase.as_deref(), "cli")
                .await?;
            report_restore(&b.name, &lines, &doc);
        }
        BackupCommands::Target { action } => target(action, &st).await?,
    }
    Ok(())
}

async fn target(action: TargetCommands, st: &patronus_web::state::AppState) -> anyhow::Result<()> {
    match action {
        TargetCommands::List { output } => {
            let list = st.backup_targets.list().await?;
            if netout::is_json(&output) {
                print!("{}", netout::to_text(&serde_json::to_value(&list)?)?);
            } else if list.is_empty() {
                println!("No remote copy is set up. `patronus backup target add` sets one up.");
            } else {
                for t in list {
                    println!(
                        "{:>3}  {:<16} {:<40} every {:>4} h{}{}  last: {}",
                        t.id,
                        t.name,
                        t.url,
                        t.interval_hours,
                        if t.encrypted { "  encrypted" } else { "" },
                        if t.enabled { "" } else { "  off" },
                        t.last_status.as_deref().unwrap_or("never run")
                    );
                }
            }
        }
        TargetCommands::Add {
            name,
            url,
            user,
            password_file,
            passphrase_file,
            every_hours,
            insecure_tls,
        } => {
            let read = |what: &str, f: &Option<PathBuf>| -> anyhow::Result<String> {
                match f {
                    Some(f) => secret::read_secret(what, Some(f), false),
                    None => Ok(String::new()),
                }
            };
            let t = TargetInput {
                name,
                url,
                username: user,
                password: read("password", &password_file)?,
                passphrase: read("passphrase", &passphrase_file)?,
                interval_hours: every_hours,
                insecure_tls,
                enabled: true,
            };
            let id = st.backup_targets.create(&t).await?;
            let _ = st
                .config_store
                .audit(
                    "cli",
                    "create",
                    "backup-target",
                    Some(&id.to_string()),
                    &json!({"name": t.name}),
                )
                .await;
            println!("Remote copy added ({id}). `patronus backup target run {id}` tests it.");
        }
        TargetCommands::Delete { id } => {
            st.backup_targets.delete(id).await?;
            println!("Removed");
        }
        TargetCommands::Run { id } => {
            let file = st.backup_targets.run(id).await?;
            println!("Copied: {file}");
        }
    }
    Ok(())
}

pub async fn factory_reset(confirm: &str, db: Option<&Path>) -> anyhow::Result<()> {
    if confirm != "RESET" {
        anyhow::bail!("Invalid request: type RESET to confirm (--confirm RESET)");
    }
    let st = websys::open(db).await?;
    let (backup, lines) = st.system.factory_reset(&st.config_store).await?;
    println!("Factory reset done. The settings as they were are kept in the backup {backup}.");
    for l in lines {
        println!("  {l}");
    }
    println!("The web accounts were kept, so you can still sign in.");
    Ok(())
}
