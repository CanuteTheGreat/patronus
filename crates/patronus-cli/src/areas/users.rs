// area-order: 210
//! `patronus users`: command definitions and dispatch (registered by build.rs).

use crate::commands::{output::Output, users};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::Subcommand;
use patronus_config::web_users::{DEFAULT_ROLE, ROLE_NAMES};
use std::path::PathBuf;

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
    List {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = Output::Text)]
        output: Output,
    },
    /// Add a web UI account (the password is asked for, or read from stdin or a file)
    Add {
        /// Account name: 1-32 letters, digits, '.', '_' or '-'
        name: String,
        /// What the account may do: admin (everything), operator (changes settings, not accounts),
        /// readonly (only looks)
        #[arg(long, value_name = "ROLE", default_value = DEFAULT_ROLE,
              value_parser = PossibleValuesParser::new(ROLE_NAMES))]
        role: String,
        /// Read the password (12+ characters) from the first line of this file
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// Let a disabled web UI account log in again
    Enable {
        /// Account name
        name: String,
    },
    /// Stop a web UI account from logging in (it is kept)
    Disable {
        /// Account name
        name: String,
    },
    /// Delete a web UI account (never the last enabled admin)
    Delete {
        /// Account name
        name: String,
    },
    /// Change what a web UI account may do
    Role {
        /// Account name
        name: String,
        /// admin (everything), operator (changes settings, not accounts), readonly (only looks)
        #[arg(value_parser = PossibleValuesParser::new(ROLE_NAMES))]
        role: String,
    },
    /// Set the password of a web UI account (asked for, or read from stdin or a file)
    #[command(name = "set-password")]
    SetPassword {
        /// Account name
        name: String,
        /// Read the password (12+ characters) from the first line of this file
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
    },
    /// Put a web UI account in a group (its privileges instead of its role); no GROUP takes it out
    Group {
        /// Account name (not an admin: admins have every privilege)
        name: String,
        /// Group name (see the System page, "Groups and privileges")
        group: Option<String>,
    },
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
            UsersCommands::List { output } => users::list(ctx.db.as_deref(), output).await?,
            UsersCommands::Add {
                name,
                role,
                password_file,
            } => users::add(ctx.db.as_deref(), &name, &role, password_file.as_deref()).await?,
            UsersCommands::Enable { name } => users::set_enabled(ctx.db.as_deref(), &name, true).await?,
            UsersCommands::Disable { name } => users::set_enabled(ctx.db.as_deref(), &name, false).await?,
            UsersCommands::Delete { name } => users::delete(ctx.db.as_deref(), &name).await?,
            UsersCommands::Role { name, role } => users::set_role(ctx.db.as_deref(), &name, &role).await?,
            UsersCommands::SetPassword { name, password_file } => {
                users::set_password(ctx.db.as_deref(), &name, password_file.as_deref()).await?
            }
            UsersCommands::Group { name, group } => {
                users::set_group(ctx.db.as_deref(), &name, group.as_deref()).await?
            }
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
    crate::help::H("users list", "", "List the web UI accounts", "patronus users list -o json"),
    crate::help::H("users add", "", "Add a web UI account", "patronus users add alice --role operator --password-file /root/alice.pw"),
    crate::help::H("users enable", "", "Let a web UI account log in again", "patronus users enable alice"),
    crate::help::H("users disable", "", "Stop a web UI account from logging in", "patronus users disable alice"),
    crate::help::H("users delete", "", "Delete a web UI account", "patronus users delete alice"),
    crate::help::H("users role", "", "Change what a web UI account may do", "patronus users role alice readonly"),
    crate::help::H("users set-password", "", "Set the password of a web UI account", "echo 'a-long-new-password' | patronus users set-password alice"),
    crate::help::H("users group", "", "Put a web UI account in a group, or take it out", "patronus users group alice vpn-admins"),
    crate::help::H("users reset-2fa", "", "Turn off the second factor of an account", "patronus users reset-2fa admin"),
    crate::help::H("users hash-password", "", "Print the hash of a password (read from stdin)", "echo 'secret' | patronus users hash-password"),
    crate::help::H("users add-local-account", "", "Add a login account in a container image", "patronus users add-local-account admin --groups wheel"),
];
