// area-order: 320
// area-cfg: feature = "certs"
//! `patronus cert`: command definitions and dispatch (registered by build.rs).

use clap::builder::PossibleValuesParser;
use clap::Subcommand;
use patronus_network::acme_dns;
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
    /// Print the public certificate of one of your authorities (PEM)
    #[command(name = "ca-cert")]
    CaCert {
        /// Authority name or id (see `patronus cert list`)
        ca: String,
    },
    /// Certificate requests: make one here, have it signed, store the answer
    Csr {
        #[command(subcommand)]
        action: CsrCommands,
    },
    /// Sign a certificate request that came from another device with one of your authorities
    Sign {
        /// File with the request (PEM)
        csr_file: PathBuf,
        #[command(flatten)]
        args: SignArgs,
    },
    /// Add a certificate (and its key) you already have
    Import {
        /// Name for the certificate
        name: String,
        /// File with the certificate(s) in PEM, with the key if it is in the same file
        #[arg(long, value_name = "FILE", required_unless_present = "pkcs12_file")]
        pem_file: Option<PathBuf>,
        /// File with the private key (PEM), when it is not in the certificate file
        #[arg(long, value_name = "FILE")]
        key_file: Option<PathBuf>,
        /// File with the first line being the passphrase of an encrypted key
        #[arg(long, value_name = "FILE")]
        key_password_file: Option<PathBuf>,
        /// A PKCS#12 (.p12 / .pfx) file instead of PEM
        #[arg(long, value_name = "FILE", conflicts_with = "pem_file")]
        pkcs12_file: Option<PathBuf>,
        /// File with the first line being the password of the PKCS#12 file
        #[arg(long, value_name = "FILE")]
        password_file: Option<PathBuf>,
        /// auto (a CA certificate becomes an authority), ca or cert
        #[arg(long, default_value = "auto", value_parser = PossibleValuesParser::new(["auto", "ca", "cert"]))]
        kind: String,
    },
    /// Let a service use a certificate; the service takes it up at once (the page's "Use for")
    #[command(name = "use-set")]
    UseSet {
        /// Which service: web, openvpn, ipsec or revproxy:FRONTEND
        target: String,
        /// Name of the certificate to use (see `patronus cert list`)
        #[arg(long)]
        cert: String,
        /// Name of the authority whose certificates clients must have (OpenVPN and IPsec)
        #[arg(long, default_value = "")]
        ca: String,
    },
    /// Show what each service uses which certificate for
    #[command(name = "use-list")]
    UseList {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(["text", "json"]))]
        output: String,
    },
    /// Change when expiry is warned about, and the address clients fetch revocation lists from
    Settings {
        /// Warn this many days before a certificate expires (1 to 365)
        #[arg(long)]
        warn_days: Option<i64>,
        /// Address clients fetch revocation lists from, e.g. https://router.example.com ("" = none)
        #[arg(long, value_name = "URL")]
        crl_base_url: Option<String>,
    },
    /// Certificates from a public authority (Let's Encrypt and others)
    Acme {
        #[command(subcommand)]
        action: AcmeCommands,
    },
}

#[derive(clap::Args)]
pub struct SignArgs {
    /// Authority that signs it
    #[arg(long)]
    pub ca: String,
    /// Name of the certificate [default: the request's]
    #[arg(long)]
    pub name: Option<String>,
    /// server, client or both
    #[arg(long, default_value = "server")]
    pub usage: String,
    /// Days the certificate is valid
    #[arg(long)]
    pub days: Option<i64>,
    /// DNS name or IP address to put in it (repeatable) [default: the request's]
    #[arg(long)]
    pub san: Vec<String>,
}

#[derive(Subcommand)]
pub enum CsrCommands {
    /// Make a key here and a certificate request for it (the request is printed as PEM)
    Create {
        /// Name of the request
        name: String,
        /// Common name (host name or user) [default: the name]
        #[arg(long)]
        cn: Option<String>,
        /// DNS name or IP address (repeatable)
        #[arg(long)]
        san: Vec<String>,
        /// server, client or both
        #[arg(long, default_value = "server")]
        usage: String,
        /// ec-p256, ec-p384, rsa-2048, rsa-3072 or rsa-4096
        #[arg(long)]
        key_type: Option<String>,
        /// Organisation to put in the subject
        #[arg(long)]
        org: Option<String>,
    },
    /// Print a stored request (PEM)
    Pem {
        /// Request name or id
        id: String,
    },
    /// Sign a stored request with one of your authorities
    Sign {
        /// Request name or id
        id: String,
        #[command(flatten)]
        args: SignArgs,
    },
    /// Store the certificate another authority made from your request
    Complete {
        /// Request name or id
        id: String,
        /// File with the certificate (PEM)
        #[arg(long, value_name = "FILE")]
        cert_file: PathBuf,
        /// File with the chain of issuers (PEM)
        #[arg(long, value_name = "FILE")]
        chain_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum AcmeCommands {
    /// The account and timing settings for public certificates
    Settings {
        #[command(subcommand)]
        action: AcmeSettingsCommands,
    },
    /// The DNS providers used to prove you own a name (dns-01)
    Provider {
        #[command(subcommand)]
        action: AcmeProviderCommands,
    },
    #[command(flatten)]
    Order(AcmeIssue),
}

#[derive(Subcommand)]
pub enum AcmeIssue {
    /// Get a certificate from the public authority (the page's "Get a public certificate")
    Issue {
        /// Name for the new certificate
        name: String,
        /// The names it is for, such as vpn.example.com (repeat the option; a *. name needs dns-01)
        #[arg(long = "domain", required = true)]
        domains: Vec<String>,
        /// How to prove you own the names: http-01 (port 80 opens briefly) or dns-01 (a DNS provider)
        #[arg(long, value_parser = PossibleValuesParser::new(patronus_network::acme::CHALLENGES), default_value = "http-01")]
        challenge: String,
        /// dns-01: the DNS provider (see `patronus cert acme provider list`)
        #[arg(long, default_value = "")]
        provider: String,
        /// Key type, such as ec256 or rsa2048; empty = the default
        #[arg(long, default_value = "")]
        key_type: String,
        /// Do not renew it automatically before it expires
        #[arg(long)]
        no_auto_renew: bool,
    },
    /// Renew a public certificate now
    Renew {
        /// Name (or id) of the certificate
        name: String,
    },
}

#[derive(Subcommand)]
pub enum AcmeSettingsCommands {
    /// Show the settings
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(["text", "json"]))]
        output: String,
    },
    /// Change the settings (only the options you give change)
    Set {
        /// letsencrypt, letsencrypt-staging, zerossl, ... or a directory URL
        #[arg(long)]
        directory: Option<String>,
        /// Contact address for expiry notices
        #[arg(long)]
        email: Option<String>,
        /// Extra CA file to trust for the server itself (absolute path)
        #[arg(long, value_name = "FILE")]
        ca_file: Option<String>,
        /// Renew this many days before expiry (1 to 89)
        #[arg(long)]
        renew_days: Option<i64>,
        /// Seconds to wait for the TXT record before asking the authority
        #[arg(long)]
        dns_wait_secs: Option<u64>,
        /// Server to ask whether the TXT record is visible (host or host:port)
        #[arg(long)]
        dns_check_server: Option<String>,
        /// Key id for external account binding (ZeroSSL)
        #[arg(long)]
        eab_kid: Option<String>,
        /// File with the first line being the external account binding key
        #[arg(long, value_name = "FILE")]
        eab_hmac_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum AcmeProviderCommands {
    /// List the DNS providers (secrets are never shown)
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = PossibleValuesParser::new(["text", "json"]))]
        output: String,
    },
    /// Add or change a DNS provider
    Set {
        /// Name of the provider
        name: String,
        /// What kind of provider
        #[arg(long, value_parser = PossibleValuesParser::new(acme_dns::KINDS))]
        kind: String,
        /// Its settings as a JSON object, e.g. {"zone":"example.com"}
        #[arg(long, value_name = "JSON")]
        config: Option<String>,
        /// File with the first line being the API token or key [default: keep the stored one]
        #[arg(long, value_name = "FILE")]
        secret_file: Option<PathBuf>,
    },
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
    crate::help::H("cert ca-cert", "", "Print the public certificate of an authority", "patronus cert ca-cert home-ca"),
    crate::help::H("cert csr", "", "Make, sign or complete certificate requests", "patronus cert csr create web --cn router.lan"),
    crate::help::H("cert csr create", "", "Make a key here and a certificate request", "patronus cert csr create web --cn router.lan --san router.lan"),
    crate::help::H("cert csr pem", "", "Print a stored certificate request", "patronus cert csr pem web"),
    crate::help::H("cert csr sign", "", "Sign a stored request with your authority", "patronus cert csr sign web --ca home-ca"),
    crate::help::H("cert csr complete", "", "Store the certificate made from your request", "patronus cert csr complete web --cert-file web.pem"),
    crate::help::H("cert sign", "", "Sign a request from another device with your authority", "patronus cert sign phone.csr --ca home-ca --name phone"),
    crate::help::H("cert import", "", "Add a certificate and key you already have", "patronus cert import web --pem-file web.pem --key-file web.key"),
    crate::help::H("cert use-list", "", "Show which certificate each service uses", "patronus cert use-list -o json"),
    crate::help::H("cert settings", "", "Set expiry warning days and the revocation list address", "patronus cert settings --warn-days 21"),
    crate::help::H("cert acme", "", "Certificates from a public authority", "patronus cert acme settings show"),
    crate::help::H("cert acme settings", "", "Show or change the public authority settings", "patronus cert acme settings show"),
    crate::help::H("cert acme settings show", "", "Show the public authority settings", "patronus cert acme settings show -o json"),
    crate::help::H("cert acme settings set", "", "Change the public authority settings", "patronus cert acme settings set --email admin@example.com"),
    crate::help::H("cert use-set", "", "Let a service use a certificate", "patronus cert use-set web --cert router.example.com"),
    crate::help::H("cert acme issue", "", "Get a certificate from the public authority", "patronus cert acme issue vpn --domain vpn.example.com"),
    crate::help::H("cert acme renew", "", "Renew a public certificate now", "patronus cert acme renew vpn"),
    crate::help::H("cert acme provider", "", "DNS providers used to prove you own a name", "patronus cert acme provider list"),
    crate::help::H("cert acme provider list", "", "List the DNS providers", "patronus cert acme provider list -o json"),
    crate::help::H("cert acme provider set", "", "Add or change a DNS provider", "patronus cert acme provider set cf --kind cloudflare --secret-file cf.token"),
];
