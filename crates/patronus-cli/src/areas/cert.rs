// area-order: 320
// area-cfg: feature = "certs"
//! `patronus cert`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Cmd {
    /// Certificates: own CAs, issue, export, revoke, expiry check
    Cert {
        #[command(subcommand)]
        action: CertCommands,
    },
}

#[derive(Subcommand)]
pub enum CertCommands {
    /// List CAs and certificates with their expiry status
    List,
    /// Create a certificate authority
    CaCreate {
        name: String,
        /// root or intermediate
        #[arg(long, default_value = "root")]
        kind: String,
        /// Issuing CA of an intermediate
        #[arg(long)]
        parent: Option<String>,
        /// ec-p256, ec-p384, rsa-2048, rsa-3072, rsa-4096
        #[arg(long)]
        key_type: Option<String>,
        #[arg(long)]
        days: Option<i64>,
    },
    /// Issue a certificate from one of your CAs
    Issue {
        name: String,
        #[arg(long)]
        ca: String,
        #[arg(long)]
        cn: Option<String>,
        /// DNS name or IP address (repeatable)
        #[arg(long)]
        san: Vec<String>,
        /// server, client or both
        #[arg(long, default_value = "server")]
        usage: String,
        #[arg(long)]
        key_type: Option<String>,
        #[arg(long)]
        days: Option<i64>,
    },
    /// Write a certificate (or CA) to a file (mode 0600)
    Export {
        id: String,
        /// the id names a CA
        #[arg(long)]
        ca: bool,
        /// pem, chain, fullchain, key, bundle or p12
        #[arg(long, default_value = "pem")]
        format: String,
        #[arg(short, long)]
        out: PathBuf,
        /// environment variable holding the PKCS#12 password
        #[arg(long)]
        password_env: Option<String>,
    },
    /// Revoke a certificate and refresh the CRL
    Revoke {
        id: String,
        #[arg(long, default_value = "unspecified")]
        reason: String,
    },
    /// Print a CA's current CRL (PEM)
    Crl { ca: String },
    /// Record expiry warnings now
    Check,
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Cert { action } => {
            commands::cert::run(action, ctx.db).await?;
        }
    }
    Ok(())
}
