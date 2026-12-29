// area-order: 180
// area-cfg: feature = "gitops"
//! `patronus gitops`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{gitops};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// GitOps: apply the firewall/NAT/interface/route resources kept in a
    /// git repository ([gitops] in patronus.toml; USE=gitops)
    Gitops {
        #[command(subcommand)]
        action: GitopsCommands,
    },
}

#[derive(Subcommand)]
pub enum GitopsCommands {
    /// Fetch the repository once and apply what changed (auto_apply decides
    /// unless --apply / --dry-run is given)
    Sync {
        /// Apply even when auto_apply is off
        #[arg(long, conflicts_with = "dry_run")]
        apply: bool,
        /// Validate and show what would change, apply nothing
        #[arg(long)]
        dry_run: bool,
        /// Repository URL instead of [gitops] repo_url
        #[arg(long)]
        repo: Option<String>,
        /// patronus.toml with the [gitops] section [default: $PATRONUS_BOOTSTRAP or /etc/patronus/patronus.toml]
        #[arg(long)]
        bootstrap: Option<PathBuf>,
        /// Engine state directory [default: /var/lib/patronus/gitops/state]
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Poll the repository and apply every new commit (the patronus-gitops service)
    Watch {
        /// patronus.toml with the [gitops] section [default: $PATRONUS_BOOTSTRAP or /etc/patronus/patronus.toml]
        #[arg(long)]
        bootstrap: Option<PathBuf>,
        /// Engine state directory [default: /var/lib/patronus/gitops/state]
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Gitops { action } => match action {
            GitopsCommands::Sync {
                apply,
                dry_run,
                repo,
                bootstrap,
                state_dir,
            } => {
                let mode = if apply {
                    Some(true)
                } else if dry_run {
                    Some(false)
                } else {
                    None
                };
                gitops::sync(
                    gitops::Options {
                        db: ctx.db,
                        bootstrap,
                        state_dir,
                        repo,
                    },
                    mode,
                )
                .await?
            }
            GitopsCommands::Watch {
                bootstrap,
                state_dir,
            } => {
                gitops::watch(gitops::Options {
                    db: ctx.db,
                    bootstrap,
                    state_dir,
                    repo: None,
                })
                .await?
            }
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("gitops", crate::help::AUTO, "Apply settings that are kept in a git repository", "patronus gitops sync --dry-run"),
    crate::help::H("gitops sync", "", "Fetch the repository once and apply what changed", "patronus gitops sync --dry-run\npatronus gitops sync --apply"),
    crate::help::H("gitops watch", "", "Apply every new commit of the repository", "patronus gitops watch"),
];
