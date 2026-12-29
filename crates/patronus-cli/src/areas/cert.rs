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
        /// Name of the certificate authority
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
        /// Days the authority is valid
        #[arg(long)]
        days: Option<i64>,
    },
    /// Issue a certificate from one of your CAs
    Issue {
        /// Name of the certificate
        name: String,
        /// Authority that signs it
        #[arg(long)]
        ca: String,
        /// Common name (host name or user)
        #[arg(long)]
        cn: Option<String>,
        /// DNS name or IP address (repeatable)
        #[arg(long)]
        san: Vec<String>,
        /// server, client or both
        #[arg(long, default_value = "server")]
        usage: String,
        /// Key type
        #[arg(long)]
        key_type: Option<String>,
        /// Days the certificate is valid
        #[arg(long)]
        days: Option<i64>,
    },
    /// Write a certificate (or CA) to a file (mode 0600)
    Export {
        /// Certificate id (see `patronus cert list`)
        id: String,
        /// the id names a CA
        #[arg(long)]
        ca: bool,
        /// pem, chain, fullchain, key, bundle or p12
        #[arg(long, default_value = "pem")]
        format: String,
        /// File to write (mode 0600)
        #[arg(short, long)]
        out: PathBuf,
        /// environment variable holding the PKCS#12 password
        #[arg(long)]
        password_env: Option<String>,
    },
    /// Revoke a certificate and refresh the CRL
    Revoke {
        /// Certificate id (see `patronus cert list`)
        id: String,
        /// Why it is revoked
        #[arg(long, default_value = "unspecified")]
        reason: String,
    },
    /// Print a CA's current CRL (PEM)
    Crl {
        /// Authority whose revocation list to print
        ca: String,
    },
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

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("cert", crate::help::SEC, "Make and manage certificates", "patronus cert list"),
    crate::help::H("cert list", "", "List authorities and certificates with their expiry", "patronus cert list"),
    crate::help::H("cert ca-create", "", "Create a certificate authority", "patronus cert ca-create home-ca --days 3650"),
    crate::help::H("cert issue", "", "Issue a certificate from one of your authorities", "patronus cert issue web --ca home-ca --cn router.lan"),
    crate::help::H("cert export", "", "Write a certificate to a file (mode 0600)", "patronus cert export web -o web.pem"),
    crate::help::H("cert revoke", "", "Revoke a certificate and refresh the list", "patronus cert revoke web --reason superseded"),
    crate::help::H("cert crl", "", "Print the revocation list of an authority", "patronus cert crl home-ca"),
    crate::help::H("cert check", "", "Record expiry warnings now", "patronus cert check"),
];
