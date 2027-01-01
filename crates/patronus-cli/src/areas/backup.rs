// area-order: 262
// area-cfg: any(feature = "web", feature = "web-multicall")
//! `patronus backup` and `patronus factory-reset`: the backup files, the remote copies and the way back to
//! first-boot settings (the System page, "Backups & history") from a shell (registered by build.rs).
//! The work is `patronus_web::state`, the code the page uses.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Backup files of the settings, and copies sent to another place
    Backup {
        #[command(subcommand)]
        action: BackupCommands,
    },
    /// Put the router back to its first-boot settings (a backup is made first)
    #[command(name = "factory-reset")]
    FactoryReset {
        /// Type RESET to confirm
        #[arg(long, value_name = "RESET")]
        confirm: String,
    },
}

#[derive(Subcommand)]
pub enum BackupCommands {
    /// List the backup files
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Make a backup file of every setting now
    Create,
    /// Copy a backup file out of the router
    Download {
        /// File name, as `backup list` shows it
        name: String,
        /// Where to write it (default: the same name in this folder)
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Delete a backup file from this router
    Delete {
        /// File name, as `backup list` shows it
        name: String,
    },
    /// Go back to the settings of a backup file on this router
    Restore {
        /// File name, as `backup list` shows it
        name: String,
    },
    /// Restore from a backup file you copied back (also an encrypted remote copy)
    #[command(name = "restore-file")]
    RestoreFile {
        /// The file
        file: PathBuf,
        /// Read the passphrase of an encrypted copy from the first line of this file
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Remote copies: a backup sent to another place on a schedule
    Target {
        #[command(subcommand)]
        action: TargetCommands,
    },
}

#[derive(Subcommand)]
pub enum TargetCommands {
    /// List the remote copies
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a remote copy (web WebDAV, SFTP or FTPS address)
    Add {
        /// Name of the remote copy
        name: String,
        /// Address: https://, http://, sftp:// or ftps://
        url: String,
        /// User name at that address
        #[arg(long, default_value = "")]
        user: String,
        /// Read the password from the first line of this file
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        /// Encrypt each backup first; read the passphrase from the first line of this file
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
        /// Hours between copies (0 = only when you run it)
        #[arg(long, default_value_t = 24)]
        every_hours: i64,
        /// Accept a certificate that cannot be checked
        #[arg(long)]
        insecure_tls: bool,
    },
    /// Remove a remote copy (copies already sent stay where they are)
    Delete {
        /// Number, as `backup target list` shows it
        id: i64,
    },
    /// Send a backup to a remote copy now
    Run {
        /// Number, as `backup target list` shows it
        id: i64,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Backup { action } => commands::backup::run(action, ctx.db.as_deref()).await,
        Cmd::FactoryReset { confirm } => {
            commands::backup::factory_reset(&confirm, ctx.db.as_deref()).await
        }
    }
}

pub const HELP: &[crate::help::H] = &[
    crate::help::H("backup", crate::help::UPD, "Make, list and restore backup files of the settings", "patronus backup list"),
    crate::help::H("backup list", "", "List the backup files", "patronus backup list"),
    crate::help::H("backup create", "", "Make a backup file of every setting now", "patronus backup create"),
    crate::help::H("backup download", "", "Copy a backup file out of the router", "patronus backup download patronus-config-20270101-0930.json --out /root/b.json"),
    crate::help::H("backup delete", "", "Delete a backup file from this router", "patronus backup delete patronus-config-20270101-0930.json"),
    crate::help::H("backup restore", "", "Go back to the settings of a backup file", "patronus backup restore patronus-config-20270101-0930.json"),
    crate::help::H("backup restore-file", "", "Restore from a backup file you copied back", "patronus backup restore-file /root/b.json"),
    crate::help::H("backup target", "", "Show and change the remote copies", "patronus backup target list"),
    crate::help::H("backup target list", "", "List the remote copies", "patronus backup target list"),
    crate::help::H("backup target add", "", "Add a remote copy on a schedule", "patronus backup target add nas sftp://nas.example.net/backups/ --user bak --password-file /root/pw"),
    crate::help::H("backup target delete", "", "Remove a remote copy", "patronus backup target delete 1"),
    crate::help::H("backup target run", "", "Send a backup to a remote copy now", "patronus backup target run 1"),
    crate::help::H("factory-reset", crate::help::UPD, "Put the router back to its first-boot settings", "patronus factory-reset --confirm RESET"),
];
