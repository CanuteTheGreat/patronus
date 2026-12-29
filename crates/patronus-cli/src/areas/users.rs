// area-order: 210
//! `patronus users`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{users};

#[derive(Subcommand)]
pub enum Cmd {
    /// Web UI accounts (recovery on the box: lost second factor)
    Users {
        #[command(subcommand)]
        action: UsersCommands,
    },
}

#[derive(Subcommand)]
pub enum UsersCommands {
    /// List the web UI accounts (role, enabled, two-factor)
    List,
    /// Turn an account's two-factor login off (lost authenticator); it can
    /// log in with its password and enrol again
    #[command(name = "reset-2fa")]
    Reset2fa {
        /// Account name
        name: String,
    },
    /// Print the argon2 hash of a password (read from stdin, one line) for a
    /// GitOps `User` resource's `password_hash`
    #[command(name = "hash-password")]
    HashPassword,
    /// Container image: add a web login account to the passwd/group/shadow
    /// files in $PATRONUS_AUTH_ETC (password: one line on stdin). On a
    /// system install use useradd / passwd instead.
    #[command(name = "add-local-account")]
    AddLocalAccount {
        /// Account name
        name: String,
        /// Groups (patronus-admin = administrator), comma separated
        #[arg(long, default_value = "patronus-admin")]
        groups: String,
        /// Directory with passwd/group/shadow [default: $PATRONUS_AUTH_ETC]
        #[arg(long)]
        dir: Option<std::path::PathBuf>,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Users { action } => match action {
            UsersCommands::List => users::list(ctx.db.as_deref()).await?,
            UsersCommands::Reset2fa { name } => users::reset_2fa(ctx.db.as_deref(), &name).await?,
            UsersCommands::HashPassword => users::hash_password()?,
            UsersCommands::AddLocalAccount { name, groups, dir } => {
                users::add_local_account(&name, &groups, dir)?
            }
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("users", crate::help::SEC, "Recover web UI accounts on this router", "patronus users list"),
    crate::help::H("users list", "", "List the web UI accounts", "patronus users list"),
    crate::help::H("users reset-2fa", "", "Turn off the second factor of an account", "patronus users reset-2fa admin"),
    crate::help::H("users hash-password", "", "Print the hash of a password (read from stdin)", "echo 'secret' | patronus users hash-password"),
    crate::help::H("users add-local-account", "", "Add a login account in a container image", "patronus users add-local-account admin --groups wheel"),
];
