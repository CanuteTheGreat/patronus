// area-order: 170
//! `patronus config`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self, apply};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Configuration history
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
}

#[derive(Subcommand)]
pub enum ConfigCommands {
    /// Put a configuration export into force: replaces and applies, undone if it does not apply
    /// (the same as `patronus deploy`)
    Deploy {
        /// Configuration file
        file: PathBuf,
    },
    /// Check that a file is a configuration export that would import (writes nothing)
    /// (the same as `patronus validate`)
    Validate {
        /// Configuration file
        file: PathBuf,
    },
    /// List configuration generations (newest first): every applied change
    /// set, with time, actor, message and the live / boot / pinned markers
    #[command(alias = "revisions")]
    Generations {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Show one generation (metadata and the declarative file)
    Show {
        /// Generation id (see `patronus config generations`)
        id: i64,
        /// Print the raw JSON document instead
        #[arg(long)]
        json: bool,
        /// Include secrets (VPN keys, PSKs, password hashes)
        #[arg(long)]
        include_secrets: bool,
    },
    /// Diff two generations (ids or `live`): per table / row / field, plus a
    /// unified text diff. One argument compares it with live; none compares
    /// live with the generation before it. Secrets show as (changed).
    Diff {
        /// Generation id or `live` (default: live, or the one before it)
        from: Option<String>,
        /// Generation id or `live` (default: live)
        to: Option<String>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Restore a generation and apply it (itself a new generation)
    Rollback {
        /// Generation id (see `patronus config generations`)
        id: i64,
        /// Apply on trial: revert automatically after N minutes unless
        /// `patronus config confirm` runs (needs `patronus applyd`)
        #[arg(long, value_name = "MINUTES")]
        confirm_in: Option<i64>,
    },
    /// Pin a generation: retention never removes it
    Pin {
        /// Generation id (see `patronus config generations`)
        id: i64,
        /// Remove the pin again
        #[arg(long)]
        unpin: bool,
    },
    /// Keep the change that was applied with --confirm-in
    Confirm,
    /// Go back to the generation before a change applied with --confirm-in,
    /// now instead of at the deadline
    RevertNow,
    /// Show the change waiting for confirmation, with the time left
    Pending,
    /// Write the whole configuration (a backup; `--declarative` for the
    /// human-readable, diff-friendly YAML file)
    Export {
        /// Output file (mode 0600) [default: stdout]
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// One stable-ordered YAML file with a version header
        #[arg(long)]
        declarative: bool,
        /// Put secrets in the file too (with --declarative; the JSON backup
        /// always has them)
        #[arg(long, requires = "declarative")]
        include_secrets: bool,
    },
    /// Replace the configuration with a declarative file or JSON backup,
    /// after validating it and showing the diff against live; reverted if
    /// it does not apply. A new generation.
    Import {
        /// File written by `patronus config export` (YAML or JSON)
        file: PathBuf,
        /// Only write the store; apply at the next `patronus apply`/boot
        #[arg(long)]
        no_apply: bool,
        /// Validate and print the diff, change nothing
        #[arg(long)]
        dry_run: bool,
        /// Apply on trial: revert after N minutes unless `config confirm`
        #[arg(long, value_name = "MINUTES")]
        confirm_in: Option<i64>,
    },
    /// Merge the new package's shipped defaults into /etc/patronus/*.toml
    /// (new keys added, your values kept, obsolete keys commented out; backup
    /// first, nothing changes if the result is invalid; resolves ._cfg files)
    Merge {
        /// Show the report and the diff, change nothing
        #[arg(long)]
        dry_run: bool,
        /// Restore the files from the backups the last merge took
        #[arg(long, conflicts_with_all = ["dry_run", "status", "snapshot_base"])]
        revert: bool,
        /// Show the last merge
        #[arg(long, conflicts_with_all = ["dry_run", "snapshot_base"])]
        status: bool,
        /// (pkg_preinst) remember the installed defaults as the merge base
        #[arg(long, conflicts_with = "dry_run")]
        snapshot_base: bool,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// Only the summary lines
        #[arg(long)]
        quiet: bool,
        /// Package version for the notes written into the files
        #[arg(long)]
        version: Option<String>,
        /// Root of the system to merge (an image build / ROOT install)
        #[arg(long, default_value = "/")]
        root: PathBuf,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Config { action } => {
            let plain = |db: Option<PathBuf>| apply::ApplyOptions {
                db,
                bootstrap: None,
                phases: None,
                dry_run: false,
            };
            match action {
                ConfigCommands::Merge {
                    dry_run,
                    revert,
                    status,
                    snapshot_base,
                    json,
                    quiet,
                    version,
                    root,
                } => {
                    commands::config_merge::run(commands::config_merge::Opts {
                        dry_run,
                        revert,
                        status,
                        snapshot_base,
                        json,
                        quiet,
                        root: &root,
                        version,
                    })
                    .await?
                }
                ConfigCommands::Generations { json } => {
                    commands::generations::list(ctx.db.as_deref(), json).await?
                }
                ConfigCommands::Show {
                    id,
                    json,
                    include_secrets,
                } => {
                    commands::generations::show(ctx.db.as_deref(), id, json, include_secrets)
                        .await?
                }
                ConfigCommands::Diff { from, to, json } => {
                    commands::generations::diff(ctx.db.as_deref(), from, to, json).await?
                }
                ConfigCommands::Rollback { id, confirm_in } => {
                    apply::rollback(id, plain(ctx.db), confirm_in).await?
                }
                ConfigCommands::Pin { id, unpin } => {
                    commands::generations::pin(ctx.db.as_deref(), id, unpin).await?
                }
                ConfigCommands::Confirm => {
                    commands::generations::confirm(ctx.db.as_deref()).await?
                }
                ConfigCommands::RevertNow => {
                    commands::generations::revert_now(ctx.db.as_deref()).await?
                }
                ConfigCommands::Pending => {
                    commands::generations::pending(ctx.db.as_deref()).await?
                }
                ConfigCommands::Export {
                    output,
                    declarative,
                    include_secrets,
                } => {
                    if declarative {
                        commands::generations::export_declarative(
                            ctx.db.as_deref(),
                            output.as_deref(),
                            include_secrets,
                        )
                        .await?
                    } else {
                        apply::export(ctx.db.as_deref(), output.as_deref()).await?
                    }
                }
                ConfigCommands::Deploy { file } => {
                    crate::areas::deploy::run(crate::areas::deploy::Cmd::Deploy { file }, ctx).await?
                }
                ConfigCommands::Validate { file } => {
                    crate::areas::validate::run(crate::areas::validate::Cmd::Validate { file }, ctx)
                        .await?
                }
                ConfigCommands::Import {
                    file,
                    no_apply,
                    dry_run,
                    confirm_in,
                } => apply::import(&file, !no_apply, dry_run, confirm_in, plain(ctx.db)).await?,
            }
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("config", crate::help::UPD, "Back up, compare and roll back the configuration", "patronus config generations\npatronus config export -o backup.json"),
    crate::help::H("config generations", "", "List every saved version of the configuration", "patronus config generations"),
    crate::help::H("config show", "", "Show one saved version", "patronus config show 12"),
    crate::help::H("config diff", "", "Compare two saved versions (or one with the live one)", "patronus config diff 11 12"),
    crate::help::H("config rollback", "", "Go back to a saved version", "patronus config rollback 11 --confirm-in 5"),
    crate::help::H("config pin", "", "Keep a saved version from being cleaned up", "patronus config pin 11"),
    crate::help::H("config confirm", "", "Keep a change that waits for confirmation", "patronus config confirm"),
    crate::help::H("config revert-now", "", "Undo a change that waits for confirmation", "patronus config revert-now"),
    crate::help::H("config pending", "", "Show the change that waits for confirmation", "patronus config pending"),
    crate::help::H("config export", "", "Write the configuration to a file (a backup)", "patronus config export -o backup.json"),
    crate::help::H("config import", "", "Replace the configuration with a backup file", "patronus config import backup.json --dry-run"),
    crate::help::H("config merge", "", "Add new defaults of a package to /etc/patronus/*.toml", "patronus config merge --dry-run"),
    crate::help::H("config deploy", "", "Put an exported configuration into force", "patronus config deploy export.json"),
    crate::help::H("config validate", "", "Check that a file would import (writes nothing)", "patronus config validate export.json"),
];
