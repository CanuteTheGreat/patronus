// area-order: 215
//! `patronus api-key`: command definitions and dispatch (registered by build.rs).

use crate::commands::{self, output::Output};
use crate::Ctx;
use clap::builder::PossibleValuesParser;
use clap::Subcommand;
use patronus_config::api_keys::{DEFAULT_SCOPE, SCOPES};

#[derive(Subcommand)]
pub enum Cmd {
    /// API keys for scripts and monitoring (System page, "API keys")
    #[command(name = "api-key")]
    ApiKey {
        #[command(subcommand)]
        action: ApiKeyCommands,
    },
}

#[derive(Subcommand)]
pub enum ApiKeyCommands {
    /// List the API keys (name, scope, expiry; never the token)
    List {
        /// Output format
        #[arg(short, long, value_enum, default_value_t = Output::Text)]
        output: Output,
    },
    /// Make an API key and show its token once (it is not stored and cannot be shown again)
    Create {
        /// What the key is for, for example monitoring (letters, digits, - _ . and spaces)
        name: String,
        /// What the key may do: readonly only reads, operator also changes settings
        #[arg(long, value_name = "SCOPE", default_value = DEFAULT_SCOPE,
              value_parser = PossibleValuesParser::new(SCOPES))]
        scope: String,
        /// The key stops working after this many days, 1-3650 [default: never]
        #[arg(long, value_name = "DAYS")]
        expires_in_days: Option<u32>,
        /// Output format
        #[arg(short, long, value_enum, default_value_t = Output::Text)]
        output: Output,
    },
    /// Revoke an API key: anything that uses it stops working at once
    Revoke {
        /// The key's id or name (see `patronus api-key list`)
        key: String,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    let db = ctx.db.as_deref();
    match cmd {
        Cmd::ApiKey { action } => match action {
            ApiKeyCommands::List { output } => commands::api_key::list(db, output).await?,
            ApiKeyCommands::Create {
                name,
                scope,
                expires_in_days,
                output,
            } => commands::api_key::create(db, &name, &scope, expires_in_days, output).await?,
            ApiKeyCommands::Revoke { key } => commands::api_key::revoke(db, &key).await?,
        },
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("api-key", crate::help::SEC, "Make, list and revoke API keys for scripts", "patronus api-key list"),
    crate::help::H("api-key list", "", "List the API keys", "patronus api-key list -o json"),
    crate::help::H("api-key create", "", "Make an API key and show its token once", "patronus api-key create monitoring --scope readonly --expires-in-days 90"),
    crate::help::H("api-key revoke", "", "Revoke an API key", "patronus api-key revoke monitoring"),
];
