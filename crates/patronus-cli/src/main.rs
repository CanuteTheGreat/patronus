//! Patronus CLI - Unified SD-WAN Management Interface

use clap::{Parser, Subcommand};
use colored::Colorize;
use std::path::PathBuf;

mod commands;
#[cfg(test)]
mod surface_tests;
#[cfg(feature = "gitops")]
use commands::gitops;
use commands::{
    apply, applyd, bgp, captiveportal, daemon, deploy, edge, firewall, init, metrics, policy, site,
    status, tunnel, users, validate, web,
};

#[derive(Parser)]
#[command(name = "patronus")]
#[command(about = "Patronus - firewall and router (full, embedded and container tiers)", long_about = None)]
#[command(disable_version_flag = true)]
struct Cli {
    /// Configuration file path
    #[arg(short, long, default_value = "/etc/patronus/config.yaml")]
    config: PathBuf,

    /// Enable verbose output
    #[arg(short, long)]
    verbose: bool,

    /// Config store (SQLite) path [default: $PATRONUS_DB or /var/lib/patronus/config.db]
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

/// Arguments shared by `import-xml`, `import-pfsense` and `import-opnsense`.
#[cfg(feature = "uci-import")]
#[derive(clap::Args)]
struct ImportXmlArgs {
    /// The config.xml export (at most 16 MiB; no DTD or entities are accepted)
    input: PathBuf,
    /// Logical name (`wan`, `opt1`) or physical device (`em0`) -> Patronus device, repeatable
    /// (`--map wan=enp0s2 --map lan=enp0s3`)
    #[arg(long = "map", value_name = "SOURCE=DEVICE")]
    map: Vec<String>,
    /// Write the store and apply it as a new configuration generation (default: dry run)
    #[arg(long, conflicts_with = "stage")]
    apply: bool,
    /// Only write the store (review with `patronus apply --dry-run`)
    #[arg(long)]
    stage: bool,
    /// With --apply: revert by itself unless confirmed within N seconds (commit-confirmed)
    #[arg(long, value_name = "SECONDS", requires = "apply")]
    confirm_in: Option<i64>,
}

#[cfg(feature = "uci-import")]
impl ImportXmlArgs {
    fn options(
        self,
        db: Option<PathBuf>,
        flavor: Option<commands::import_xml::Flavor>,
    ) -> commands::import_xml::Options {
        commands::import_xml::Options {
            db,
            input: self.input,
            flavor,
            maps: self.map,
            apply: self.apply,
            stage: self.stage,
            confirm_in: self.confirm_in,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Read the previous boot's embedded system, service, and kernel log checkpoint.
    Logs {
        /// Read the previous boot instead of the live log.
        #[arg(long, required = true)]
        previous_boot: bool,
    },

    /// Apply the whole stored configuration to the system, in dependency
    /// order: sysctl -> interfaces/VLANs -> routes -> firewall/NAT ->
    /// services. Seeds the safe default ruleset on first boot. This is what
    /// the boot unit runs.
    Apply {
        /// Bootstrap file with [network] wan_interface/lan_interface
        /// [default: $PATRONUS_BOOTSTRAP or /etc/patronus/patronus.toml]
        #[arg(long)]
        bootstrap: Option<PathBuf>,

        /// Only these phases (sysctl, interfaces, routes, firewall, services)
        #[arg(long = "phase")]
        phases: Vec<String>,

        /// Print what would be applied (nft script, sysctls, ...) and change nothing
        #[arg(long)]
        dry_run: bool,
    },

    /// Check the setup: roles, links, addresses, dhcpcd.conf, DHCP server, DNS, firewall, web UI. PASS or FAIL per item with
    /// the exact fix; exits 1 when something fails.
    Doctor {
        /// Run the boot pass again (the same healing) before checking
        #[arg(long)]
        repair: bool,
        /// Write the support bundle (tar.gz under /root, secrets redacted) and print its path
        #[arg(long)]
        bundle: bool,
        /// Machine-readable result
        #[arg(long)]
        json: bool,
    },

    /// Device names pinned to the NICs' permanent MACs: the boot-time restore that gives a
    /// NIC on another PCI slot its name back, status, manual pin / unpin
    #[command(name = "nic-identity")]
    NicIdentity {
        #[command(subcommand)]
        action: NicIdentityCommands,
    },

    /// NIC offload tunables (checksum, TSO, GSO, GRO, LRO, VLAN offload; ethtool -K): what a card
    /// offers, set / unset a feature per interface, apply the stored settings
    Offload {
        #[command(subcommand)]
        action: OffloadCommands,
    },

    /// Import an OpenWrt UCI config (a `sysupgrade -b` tarball or a directory
    /// with etc/config/*) into the config store. Review with `patronus apply
    /// --dry-run`.
    #[cfg(feature = "uci-import")]
    #[command(
        name = "import-xml",
        about = "Import a pfSense or OPNsense config.xml (dry run unless --apply or --stage)"
    )]
    ImportXml {
        /// Product of the file (auto reads it from the root element)
        #[arg(long, default_value = "auto")]
        flavor: String,
        #[command(flatten)]
        args: ImportXmlArgs,
    },
    /// Import a pfSense config.xml (same as `import-xml --flavor pfsense`)
    #[cfg(feature = "uci-import")]
    #[command(name = "import-pfsense")]
    ImportPfsense {
        #[command(flatten)]
        args: ImportXmlArgs,
    },
    /// Import an OPNsense config.xml (same as `import-xml --flavor opnsense`)
    #[cfg(feature = "uci-import")]
    #[command(name = "import-opnsense")]
    ImportOpnsense {
        #[command(flatten)]
        args: ImportXmlArgs,
    },

    #[cfg(feature = "uci-import")]
    #[command(name = "import-uci")]
    ImportUci {
        /// Tarball (.tar.gz) or directory (omit with --ssh)
        input: Option<PathBuf>,
        /// Read the configuration straight from the running OpenWrt router over ssh
        /// (`root@192.0.2.1` or `root@192.0.2.1:2222`); keys never touch a file outside a 0700 scratch dir
        #[arg(long, value_name = "USER@HOST[:PORT]")]
        ssh: Option<String>,
        /// Print what would be written and write nothing
        #[arg(long)]
        dry_run: bool,
        /// UCI interface (or wifi-iface section) -> Patronus device, repeatable
        /// (`--map lan=br-lan --map wwan=wl24-sta`)
        #[arg(long = "map", value_name = "UCI=DEVICE")]
        map: Vec<String>,
        /// Import dynamic-DNS clients switched OFF (a rehearsal on a test box must not
        /// publish its addresses under the live router's names); switch them on at cutover
        #[arg(long)]
        ddns_disabled: bool,
    },

    /// The update settings as KEY=VALUE lines, for the small routers' updater script (read only)
    #[command(name = "update-settings", hide = true)]
    UpdateSettings,

    /// Called by hostapd (through `hostapd_cli -a`) when a station joins with
    /// a Patronus key id: a pending Wi-Fi device learns its MAC (USE=wifi-ap)
    #[cfg(feature = "wifi-ap")]
    #[command(name = "wifi-event", hide = true)]
    WifiEvent {
        /// hostapd interface
        iface: String,
        /// station MAC
        mac: String,
        /// `dev-<id>`
        keyid: String,
    },

    /// Called by `ap-event` when a station is authorised on this access point: tells it where the gateway is (a unicast
    /// ARP reply / neighbour advertisement, to that station only) so a roam does not stall on its 1 s ARP retry
    #[cfg(feature = "wifi-ap")]
    #[command(name = "l2-nudge", hide = true)]
    L2Nudge {
        /// bridge the station is behind (br-lan)
        #[arg(long)]
        iface: String,
        /// the station's MAC
        #[arg(long)]
        station: String,
        /// the station's IPv4 address, when known
        #[arg(long)]
        station_ip: Option<std::net::Ipv4Addr>,
        #[arg(long)]
        gw_ip: Option<std::net::Ipv4Addr>,
        #[arg(long)]
        gw_mac: Option<String>,
        /// the router's link-local IPv6 address
        #[arg(long)]
        router6: Option<std::net::Ipv6Addr>,
        #[arg(long)]
        router6_mac: Option<String>,
    },

    /// Automatic Wi-Fi channel choice (USE=wifi-ap): the per-network service, a manual
    /// re-check, and the channel of every network with the reason
    #[cfg(feature = "wifi-ap")]
    #[command(name = "wifi-chan")]
    WifiChan {
        #[command(subcommand)]
        action: WifiChanCommands,
    },

    /// Zero-touch provisioning: fetch the configuration named in the
    /// [provisioning] section of patronus.toml (url, optional
    /// passphrase_file for an encrypted bundle), import it and apply it.
    /// Runs once (a marker is kept in the store); --force repeats it.
    Ztp {
        /// Bootstrap file [default: $PATRONUS_BOOTSTRAP or /etc/patronus/patronus.toml]
        #[arg(long)]
        bootstrap: Option<PathBuf>,
        /// Provision again although it already happened
        #[arg(long)]
        force: bool,
    },

    /// Root apply broker for patronus-web (runs one named applier on
    /// request over a unix socket; see patronus_network::applyd) and the
    /// periodic dynamic DNS refresh
    Applyd {
        /// Socket path [default: $PATRONUS_APPLYD_SOCKET or /run/patronus/applyd.sock]
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Group allowed to connect (patronus-web's group)
        #[arg(long, default_value = "patronus")]
        group: String,
    },

    /// Inbound access through a relay host when a WAN has no public address
    /// (CGNAT backup line): settings, the relay host's config, live status
    /// (docs/INBOUND-RELAY.md)
    Relay {
        #[command(subcommand)]
        action: RelayCommands,
    },

    /// DB-IP lite country + ASN databases for the traffic insight (the
    /// monthly update job runs `patronus ipdb update`)
    Ipdb {
        #[command(subcommand)]
        action: IpdbCommands,
    },

    /// Updates: track and policy, status, check, apply (`patronus update` = status)
    Update {
        #[command(subcommand)]
        action: Option<UpdateCommands>,
    },

    /// Automatic updates of a full router (the hourly timer calls `run`; the engine decides)
    Autoupdate {
        #[command(subcommand)]
        action: AutoupdateCommands,
    },

    /// Configuration history
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },

    /// GitOps: apply the firewall/NAT/interface/route resources kept in a
    /// git repository ([gitops] in patronus.toml; USE=gitops)
    #[cfg(feature = "gitops")]
    Gitops {
        #[command(subcommand)]
        action: GitopsCommands,
    },

    /// Signed plugins: make keys and bundles, check a bundle (USE=plugins)
    #[cfg(feature = "plugins")]
    Plugin {
        #[command(subcommand)]
        action: PluginCommands,
    },

    /// Access-point Wi-Fi of a router-tier unit (/etc/patronus/ap.env) as a declarative document:
    /// export it, plan a change, apply it (radios restart and are verified, rolled back on failure)
    #[cfg(feature = "wifi-ap")]
    #[command(name = "ap-wifi")]
    ApWifi {
        #[command(subcommand)]
        action: ApWifiCommands,
    },

    /// Web UI accounts (recovery on the box: lost second factor)
    Users {
        #[command(subcommand)]
        action: UsersCommands,
    },

    /// Initialize a new Patronus deployment
    Init {
        /// Deployment name
        #[arg(short, long)]
        name: String,

        /// Organization name
        #[arg(short, long)]
        org: Option<String>,
    },

    /// Manage sites
    Site {
        #[command(subcommand)]
        action: SiteCommands,
    },

    /// Manage tunnels
    Tunnel {
        #[command(subcommand)]
        action: TunnelCommands,
    },

    /// Manage routing policies
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },

    /// Guest network: an isolated VLAN/Wi-Fi network for visitors (USE=guest)
    #[cfg(feature = "guest")]
    Guest {
        #[command(subcommand)]
        action: GuestCommands,
    },

    /// Cron jobs: scheduled commands, written to /etc/cron.d/patronus-jobs
    Cron {
        #[command(subcommand)]
        action: CronCommands,
    },

    /// Kea DDNS (USE=kea-ddns)
    KeaDdns {
        #[command(subcommand)]
        action: KeaDdnsCommands,
    },

    /// UDP broadcast relay (USE=udp-relay)
    UdpRelay {
        #[command(subcommand)]
        action: UdpRelayCommands,
    },

    /// SD-WAN edge agent (join the overlay of a Patronus SD-WAN dashboard)
    Edge {
        #[command(subcommand)]
        action: EdgeCommands,
    },

    /// HA WAN self-fencing controller (USE=ha)
    #[cfg(feature = "ha")]
    HaFence {
        #[command(subcommand)]
        action: commands::hafence::HaFenceCommands,
    },

    /// HA v2 WAN gate runtime (USE=ha, off unless ha.v2)
    #[cfg(feature = "ha")]
    HaGate {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// HA v2 lease sync service (USE=ha, off unless ha.v2)
    #[cfg(feature = "ha")]
    HaLink {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },

    /// HA v2 shared LAN identity pieces (USE=ha, off unless ha.v2)
    #[cfg(feature = "ha")]
    HaIdentity {
        #[command(subcommand)]
        action: commands::haidentity::HaIdentityCommands,
    },

    /// HA configuration sync and passive standby, headless (USE=ha)
    #[cfg(all(feature = "ha", feature = "web"))]
    HaSync {
        #[command(subcommand)]
        action: commands::hasync::HaSyncCommands,
    },

    /// Certificates: own CAs, issue, export, revoke, expiry check
    #[cfg(feature = "certs")]
    Cert {
        #[command(subcommand)]
        action: CertCommands,
    },

    /// BGP routing management
    Bgp {
        #[command(subcommand)]
        action: BgpCommands,
    },

    /// Start the web management interface
    /// (what patronus-web.service's ExecStart actually invokes)
    Web {
        /// Bind address
        #[arg(short, long, default_value = "0.0.0.0:8080")]
        addr: String,
    },

    /// Manage nftables firewall rules
    /// (what patronus-firewall.service's ExecStart/ExecStop actually invoke)
    Firewall {
        #[command(subcommand)]
        action: FirewallCommands,
    },

    /// Guest WiFi captive portal
    CaptivePortal {
        #[command(subcommand)]
        action: CaptivePortalCommands,
    },

    /// Show system status
    Status {
        /// Show detailed status
        #[arg(short, long)]
        detailed: bool,
    },

    /// Start the control plane daemon
    Daemon {
        /// Bind address
        #[arg(short, long, default_value = "0.0.0.0:8080")]
        bind: String,
    },

    /// Put a configuration export into force (like `config import`: replaces and applies, undone if it does not apply)
    Deploy {
        /// Configuration file
        file: PathBuf,
    },

    /// Check that a file is a Patronus configuration export that would import (writes nothing)
    Validate {
        /// Configuration file
        file: PathBuf,
    },

    /// Show metrics and statistics
    Metrics {
        #[command(subcommand)]
        action: MetricsCommands,
    },
}

#[derive(Subcommand)]
enum SiteCommands {
    /// Create a new site
    Create {
        /// Site name
        name: String,

        /// Site location
        #[arg(short, long)]
        location: String,

        /// Site IP address
        #[arg(short, long)]
        address: String,
    },

    /// List all sites
    List,

    /// Show site details
    Show {
        /// Site name or ID
        site: String,
    },

    /// Delete a site
    Delete {
        /// Site name or ID
        site: String,
    },
}

#[derive(Subcommand)]
enum TunnelCommands {
    /// Create a new tunnel
    Create {
        /// Tunnel name
        name: String,

        /// Source site
        #[arg(short, long)]
        source: String,

        /// Destination site
        #[arg(short, long)]
        destination: String,

        /// Tunnel protocol (wireguard, ipsec, gre)
        #[arg(short, long, default_value = "wireguard")]
        protocol: String,
    },

    /// List all tunnels
    List,

    /// Show tunnel details
    Show {
        /// Tunnel name or ID
        tunnel: String,
    },

    /// Start a tunnel
    Start {
        /// Tunnel name or ID
        tunnel: String,
    },

    /// Stop a tunnel
    Stop {
        /// Tunnel name or ID
        tunnel: String,
    },

    /// Delete a tunnel
    Delete {
        /// Tunnel name or ID
        tunnel: String,
    },
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Create a routing policy
    Create {
        /// Policy name
        name: String,

        /// Source subnet
        #[arg(short, long)]
        source: String,

        /// Destination subnet
        #[arg(short, long)]
        destination: String,

        /// Action (allow, deny, route)
        #[arg(short, long)]
        action: String,

        /// Priority (lower = higher priority)
        #[arg(short, long, default_value = "100")]
        priority: u32,
    },

    /// List all policies
    List,

    /// Show policy details
    Show {
        /// Policy name or ID
        policy: String,
    },

    /// Delete a policy
    Delete {
        /// Policy name or ID
        policy: String,
    },
}

#[cfg(feature = "guest")]
#[derive(Subcommand)]
pub enum GuestCommands {
    /// Every setting (secrets masked) and the vouchers
    Show,
    /// Live state: bridge, DHCP/DNS, firewall table, clients, access, Wi-Fi
    Status,
    /// Change settings, e.g. `patronus guest set vlan_id=40 down_kbit=20000 enabled=true`
    Set {
        /// key=value pairs (see `patronus guest show` for the keys)
        #[arg(required = true)]
        pairs: Vec<String>,
    },
    /// Switch the guest network on
    Enable,
    /// Switch the guest network off (bridge, VLAN, DHCP and firewall table are removed)
    Disable,
    /// Timed access: open for N minutes (the network closes by itself)
    Open {
        #[arg(default_value_t = 240)]
        minutes: i64,
    },
    /// Timed access: close now
    Close,
    /// Generate a new shared guest Wi-Fi password and print it once
    NewPassword,
    /// Make a voucher (its own Wi-Fi password that expires) and print the password once
    Voucher {
        #[arg(long)]
        name: Option<String>,
        /// valid for this many minutes (0 = never expires)
        #[arg(long, default_value_t = 1440)]
        minutes: i64,
    },
    /// List the vouchers
    Vouchers,
    /// Delete a voucher by id
    VoucherDelete { id: i64 },
}

#[cfg(feature = "certs")]
#[derive(Subcommand)]
enum CertCommands {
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

#[derive(Subcommand)]
pub enum CronCommands {
    /// The stored jobs
    List,
    /// The cron file the enabled jobs render to
    Show,
    /// Live state: cronie installed/running, file present
    Status,
    /// Add a job, e.g. `patronus cron add backup "30 2 * * *" "/usr/local/bin/backup.sh" --user root`
    Add {
        /// Short unique name
        name: String,
        /// Five cron fields in one quoted argument: minute hour day-of-month month day-of-week
        schedule: String,
        /// One-line command (run by /bin/sh)
        command: String,
        /// Account to run as
        #[arg(long, default_value = "nobody", value_parser = ["nobody", "root"])]
        user: String,
        #[arg(long)]
        description: Option<String>,
        /// Store it switched off
        #[arg(long)]
        disabled: bool,
    },
    /// Delete a job by name
    Remove { name: String },
    /// Switch a job on
    Enable { name: String },
    /// Switch a job off (kept in the list, removed from the cron file)
    Disable { name: String },
}

#[derive(Subcommand)]
enum KeaDdnsCommands {
    /// Run the RFC 2136 receiver (what the patronus-daemon@kea-ddns-sink service does)
    Run {
        /// Generated receiver configuration (JSON)
        #[arg(long)]
        conf: PathBuf,
        /// Where to write the counters and the registered names (JSON), refreshed every few seconds
        #[arg(long)]
        stats: Option<PathBuf>,
    },
    /// Print the Kea DDNS configuration the stored settings resolve to (the secret is hidden)
    Show,
}

#[derive(Subcommand)]
enum UdpRelayCommands {
    /// Run the relay (what the patronus-daemon@udp-relay service does)
    Run {
        /// Generated relay configuration (JSON)
        #[arg(long)]
        conf: PathBuf,
        /// Where to write the counters (JSON), refreshed every 2 s
        #[arg(long)]
        stats: Option<PathBuf>,
    },
    /// Print the configuration the relay would run with, from the store
    Show,
}

#[derive(Subcommand)]
enum EdgeCommands {
    /// Run the agent (what the patronus-daemon@edge-agent service does)
    Run,
    /// One enroll/sync/measure/report round, then exit
    Sync,
    /// What the agent last did
    Status,
}

#[derive(Subcommand)]
enum BgpCommands {
    /// Configure BGP peer
    Peer {
        /// Peer IP address
        #[arg(short, long)]
        address: String,

        /// Peer AS number
        #[arg(short = 's', long)]
        asn: u32,

        /// Our AS number (default: the stored one, else 65001)
        #[arg(long)]
        local_asn: Option<u32>,

        /// Router ID (an IPv4 address); required the first time
        #[arg(long)]
        router_id: Option<String>,
    },

    /// Show BGP status
    Status,

    /// Show BGP routes
    Routes,
}

#[derive(Subcommand)]
enum OffloadCommands {
    /// Features of every NIC (or DEVICE): state now, changeable or fixed, what is set
    Show {
        device: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Save and apply: INTERFACE is a device (enp0s3) or a role (@wan, @lan); FEATURE one of
    /// rx tx sg tso gso gro lro rxvlan txvlan rxhash; STATE on or off
    Set {
        interface: String,
        feature: String,
        state: String,
    },
    /// Stop managing a feature (the card keeps its present state until the next boot)
    Unset { interface: String, feature: String },
    /// Make the kernel match the stored settings (the boot does this too)
    Apply,
}

#[derive(Subcommand)]
enum NicIdentityCommands {
    /// Give every pinned NIC its pinned name back and record new NICs. `--boot` (the boot
    /// unit, before the network is configured) may take links down to rename them
    Restore {
        #[arg(long)]
        boot: bool,
    },
    /// Pins, NICs present, the live check and the last boot report
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Pin NAME to the NIC that carries it now
    Pin {
        name: String,
        /// Adopt a different NIC for a name that is already pinned (a replaced card)
        #[arg(long)]
        replace: bool,
    },
    /// Drop the pin of NAME
    Unpin { name: String },
}

#[cfg(feature = "wifi-ap")]
#[derive(Subcommand)]
enum WifiChanCommands {
    /// The service of one network: nightly re-check and "re-check now" requests
    Run {
        /// Wi-Fi network name
        network: String,
    },
    /// One re-check now (samples, hysteresis, channel switch)
    Recheck {
        /// Wi-Fi network name
        network: String,
    },
    /// The channel of every network and the last decisions
    Status,
}

#[derive(Subcommand)]
enum UsersCommands {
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

#[cfg(feature = "wifi-ap")]
#[derive(Subcommand)]
enum ApWifiCommands {
    /// Settings (no passphrases), live radio state (channel, width) and BSS states as JSON
    Show,
    /// The settings as a declarative YAML document (no passphrases; --json for JSON)
    Export {
        #[arg(long)]
        json: bool,
    },
    /// Validate a document and show what applying it would change (nothing is written)
    Plan {
        /// YAML or JSON document (`-` = stdin)
        file: std::path::PathBuf,
    },
    /// Apply a document: write ap.env, restart the radios, verify every network (rolled back on failure)
    Apply {
        /// YAML or JSON document (`-` = stdin)
        file: std::path::PathBuf,
    },
}

#[cfg(feature = "plugins")]
#[derive(Subcommand)]
enum PluginCommands {
    /// Make an ed25519 signing key pair (<out>.key private, <out>.pub public)
    Keygen {
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Pack a plugin directory (plugin.json + files/) into a signed bundle
    Pack {
        dir: std::path::PathBuf,
        #[arg(long)]
        key: std::path::PathBuf,
        #[arg(long)]
        out: std::path::PathBuf,
    },
    /// Check a bundle against a public key file
    Verify {
        bundle: std::path::PathBuf,
        #[arg(long = "pub")]
        public: std::path::PathBuf,
    },
}

#[cfg(feature = "gitops")]
#[derive(Subcommand)]
enum GitopsCommands {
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

#[derive(Subcommand)]
enum RelayCommands {
    /// Print the relay settings
    Show,
    /// Change relay settings (only the given ones)
    Set {
        /// WireGuard interface carrying the relay tunnel (empty = relay off)
        #[arg(long)]
        interface: Option<String>,
        /// The relay's public address(es) clients use (IPv4 and/or IPv6)
        #[arg(long)]
        public_address: Option<String>,
        /// fallback (DDNS publishes the relay only while no WAN has a public IPv4) or always
        #[arg(long)]
        mode: Option<String>,
        /// Public ports of the relay forwarded to the router, e.g. "udp/51820, tcp/443"
        #[arg(long)]
        forwards: Option<String>,
        /// Relay host: its public interface (empty = any)
        #[arg(long)]
        host_wan_interface: Option<String>,
        /// Relay host: name of the WireGuard interface it creates
        #[arg(long)]
        host_tunnel_interface: Option<String>,
    },
    /// Print the relay host's wg-quick configuration (no private key in it)
    HostConfig,
    /// Tunnel state, WAN addresses and what dynamic DNS publishes
    Status,
}

#[derive(Subcommand)]
enum IpdbCommands {
    /// Download the country and ASN databases when they are due
    Update {
        /// Download even if the current files are fresh
        #[arg(long)]
        force: bool,
    },
    /// Show the files, their age and the last result
    Status,
}

#[derive(Subcommand)]
enum UpdateCommands {
    /// Show (or with options set) the update channel and mirror
    Channel {
        /// stable, testing or daily (development = daily); the same setting as `update set --track`
        #[arg(long)]
        set: Option<String>,
        /// Overlay mirror (git or rsync URL; "" = the default)
        #[arg(long)]
        mirror: Option<String>,
        /// Binary package host URL, or "none"
        #[arg(long)]
        binhost: Option<String>,
    },
    /// Track and Updates: what is chosen, what is available, the window and the device's start time
    Settings,
    /// The tracks this machine can follow, each with its newest version and date
    Tracks,
    /// Change the update settings: --track stable|testing|daily, --updates none|in-series|all, --window HH:MM-HH:MM, --restart-in-window yes|no
    Set {
        /// stable, testing or daily (only a track that is offered)
        #[arg(long)]
        track: Option<String>,
        /// none, in-series or all
        #[arg(long, alias = "policy")]
        updates: Option<String>,
        /// Nightly window (local time), full routers: 03:00-05:00
        #[arg(long)]
        window: Option<String>,
        /// Small routers: allow the restart an update needs inside the window (yes or no)
        #[arg(long)]
        restart_in_window: Option<String>,
    },
    /// (Re)write Portage's update configuration from the current settings (repos.conf etc.); changes nothing else
    Configure,
    /// Sync the overlay and list pending updates (background job)
    Check {
        /// Do not sync the trees first
        #[arg(long)]
        no_sync: bool,
    },
    /// Update the Patronus package (or everything: --scope world)
    Apply {
        #[arg(long, default_value = "patronus")]
        scope: String,
    },
    /// The last check and the running/last job
    Status,
}

#[derive(Subcommand)]
enum AutoupdateCommands {
    /// One trigger: in the window, on the policy's terms, with snapshot, health check and rollback (root)
    Run {
        /// Ignore the window and the once-a-night rule (policy None, holds, locks and HA still apply)
        #[arg(long)]
        now: bool,
    },
    /// The last result, reboot-needed, any interrupted run
    Status,
    /// What a run would do now (nothing is changed or contacted)
    Plan,
    /// Measure WAN, DNS, DHCP, firewall, VPN and the web page as the updater does
    Health,
    /// First thing at start-up (boot unit, before the Patronus services): finish or undo an update a power cut interrupted,
    /// and count the start of a machine whose new version is still on trial (root)
    Recover {
        /// Early start-up: nothing is restarted or measured
        #[arg(long)]
        boot: bool,
    },
    /// After the Patronus services started: measure a version on trial; healthy confirms it, worse than before the update
    /// takes the previous version back (root)
    Confirm,
    /// HA pair: the peer's operator API key (read its update mark) and the minutes the first node must be healthy
    Ha {
        /// Operator API key made on the OTHER node
        #[arg(long)]
        peer_key: Option<String>,
        /// Minutes the first node must have been healthy before the second starts (default 30)
        #[arg(long)]
        soak_min: Option<u32>,
    },
}

#[derive(Subcommand)]
enum ConfigCommands {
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
        from: Option<String>,
        to: Option<String>,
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
        id: i64,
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

#[derive(Subcommand)]
enum FirewallCommands {
    /// Load every stored filter + NAT rule into nftables (atomically);
    /// same as `patronus apply --phase firewall`
    Apply {
        /// Bootstrap file (see `patronus apply --help`)
        #[arg(long)]
        bootstrap: Option<PathBuf>,

        /// Print the nft script instead of loading it
        #[arg(long)]
        dry_run: bool,
    },

    /// Flush all Patronus-managed nftables rules
    Flush,
}

#[derive(Subcommand)]
enum CaptivePortalCommands {
    /// Start the captive portal HTTP server
    Serve {
        /// Bind address for the portal HTTP server
        #[arg(short, long)]
        addr: Option<String>,

        /// Network interface to intercept guest traffic on
        #[arg(short, long)]
        interface: Option<String>,
    },
}

#[derive(Subcommand)]
enum MetricsCommands {
    /// Show traffic statistics
    Traffic,

    /// Show link health
    Health,

    /// Show bandwidth usage
    Bandwidth,
}

/// `patronus ... | head` or `| grep -q`: when the reader goes away, end quietly like other Unix
/// tools (killed by SIGPIPE) instead of panicking in `println!` with "failed printing to
/// stdout: Broken pipe" (Rust starts programs with SIGPIPE ignored).
#[cfg(unix)]
fn restore_default_sigpipe() {
    // SAFETY: only resets the process-wide disposition of SIGPIPE to the default action; no
    // handler code runs and nothing in this program relies on SIGPIPE being ignored.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn restore_default_sigpipe() {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    restore_default_sigpipe();
    // Multi-call (embedded tier, feature `web-multicall`): invoked as
    // `patronus-web` (a link to this binary) it is the web UI server, so the
    // router image carries std, tokio, SQLite and the appliers once.
    #[cfg(feature = "web-multicall")]
    if std::env::args_os()
        .next()
        .and_then(|a| {
            std::path::Path::new(&a)
                .file_name()
                .map(|n| n == "patronus-web")
        })
        .unwrap_or(false)
    {
        let rest: Vec<String> = std::env::args().skip(1).collect();
        if let Some((text, code)) = patronus_web::server::cli_flags(&rest) {
            if code == 0 {
                print!("{text}");
            } else {
                eprint!("{text}");
            }
            std::process::exit(code);
        }
        patronus_web::server::init_tracing();
        // a server that could not start must end the process, not wait for the runtime's background tasks
        if let Err(e) = patronus_web::server::run().await {
            eprintln!("patronus-web: {e:#}");
            std::process::exit(1);
        }
        return Ok(());
    }
    // `patronus --version` / `-V`: version, channel, build time (Pacific) and commit of this build
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("{}", patronus_core::buildinfo::current().line("patronus"));
        return Ok(());
    }
    let cli = Cli::parse();

    // Initialize logging. Logs go to stderr: stdout is the command's output
    // (`config export`, `config generations --json`, ... are piped and parsed).
    if cli.verbose {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::io::stderr)
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_writer(std::io::stderr)
            .init();
    }

    match cli.command {
        Commands::Logs { previous_boot: _ } => {
            use std::io::Write;
            let archive = patronus_core::boot_logs::previous_boot()
                .map_err(|error| anyhow::anyhow!("Previous boot log unavailable: {error}"))?;
            std::io::stdout().lock().write_all(&archive)?;
        }

        Commands::Init { name, org } => {
            println!("{}", "Initializing Patronus SD-WAN...".bright_blue().bold());
            init::handle_init(name, org, cli.config).await?;
        }

        Commands::Site { action } => {
            site::handle_site_command(action, cli.config).await?;
        }

        Commands::Tunnel { action } => {
            tunnel::handle_tunnel_command(action, cli.config).await?;
        }

        Commands::Policy { action } => {
            policy::handle_policy_command(action, cli.config).await?;
        }

        #[cfg(feature = "guest")]
        Commands::Guest { action } => {
            commands::guest::run(action, cli.db).await?;
        }

        Commands::Cron { action } => {
            commands::cron::run(action, cli.db).await?;
        }

        Commands::KeaDdns { action } => {
            commands::keaddns::run(action, cli.db).await?;
        }

        Commands::UdpRelay { action } => {
            commands::udprelay::run(action, cli.db).await?;
        }

        Commands::Edge { action } => {
            edge::handle_edge_command(action, cli.db).await?;
        }

        #[cfg(feature = "ha")]
        Commands::HaFence { action } => {
            commands::hafence::run(action)?;
        }

        #[cfg(feature = "ha")]
        Commands::HaGate { args } => {
            commands::haidentity::run_gate(args)?;
        }

        #[cfg(feature = "ha")]
        Commands::HaLink { args } => {
            commands::haidentity::run_link(args)?;
        }

        #[cfg(feature = "ha")]
        Commands::HaIdentity { action } => {
            commands::haidentity::run(action)?;
        }

        #[cfg(all(feature = "ha", feature = "web"))]
        Commands::HaSync { action } => {
            commands::hasync::run(action, cli.db).await?;
        }

        #[cfg(feature = "certs")]
        Commands::Cert { action } => {
            commands::cert::run(action, cli.db).await?;
        }

        Commands::Bgp { action } => {
            bgp::handle_bgp_command(action, cli.db).await?;
        }

        Commands::Web { addr } => {
            web::handle_web_command(addr, cli.config, cli.db).await?;
        }

        Commands::Firewall { action } => {
            firewall::handle_firewall_command(action, cli.db).await?;
        }

        Commands::Apply {
            bootstrap,
            phases,
            dry_run,
        } => {
            apply::run(apply::ApplyOptions {
                db: cli.db,
                bootstrap,
                phases: apply::parse_phases(&phases)?,
                dry_run,
            })
            .await?;
        }

        Commands::Doctor {
            repair,
            bundle,
            json,
        } => commands::doctor::run(cli.db, repair, bundle, json).await?,

        Commands::Offload { action } => match action {
            OffloadCommands::Show { device, json } => {
                commands::offload::show(cli.db, device, json).await?
            }
            OffloadCommands::Set {
                interface,
                feature,
                state,
            } => commands::offload::set(cli.db, interface, feature, state).await?,
            OffloadCommands::Unset { interface, feature } => {
                commands::offload::unset(cli.db, interface, feature).await?
            }
            OffloadCommands::Apply => commands::offload::apply(cli.db).await?,
        },

        Commands::NicIdentity { action } => match action {
            NicIdentityCommands::Restore { boot } => {
                commands::nic_identity::restore(cli.db, boot).await?
            }
            NicIdentityCommands::Status { json } => {
                commands::nic_identity::status(cli.db, json).await?
            }
            NicIdentityCommands::Pin { name, replace } => {
                commands::nic_identity::pin(cli.db, name, replace).await?
            }
            NicIdentityCommands::Unpin { name } => {
                commands::nic_identity::unpin(cli.db, name).await?
            }
        },

        #[cfg(feature = "wifi-ap")]
        Commands::ApWifi { action } => match action {
            ApWifiCommands::Show => commands::apwifi::show()?,
            ApWifiCommands::Export { json } => commands::apwifi::export(json)?,
            ApWifiCommands::Plan { file } => commands::apwifi::plan(file)?,
            ApWifiCommands::Apply { file } => commands::apwifi::apply(file)?,
        },

        Commands::Users { action } => match action {
            UsersCommands::List => users::list(cli.db.as_deref()).await?,
            UsersCommands::Reset2fa { name } => users::reset_2fa(cli.db.as_deref(), &name).await?,
            UsersCommands::HashPassword => users::hash_password()?,
            UsersCommands::AddLocalAccount { name, groups, dir } => {
                users::add_local_account(&name, &groups, dir)?
            }
        },

        #[cfg(feature = "wifi-ap")]
        Commands::WifiChan { action } => match action {
            WifiChanCommands::Run { network } => commands::wifi::chan_run(cli.db, network).await?,
            WifiChanCommands::Recheck { network } => {
                commands::wifi::chan_recheck(cli.db, network).await?
            }
            WifiChanCommands::Status => commands::wifi::chan_status(cli.db).await?,
        },

        #[cfg(feature = "wifi-ap")]
        Commands::L2Nudge {
            iface,
            station,
            station_ip,
            gw_ip,
            gw_mac,
            router6,
            router6_mac,
        } => {
            let gw = gw_ip.zip(gw_mac.as_deref());
            let r6 = router6.zip(router6_mac.as_deref());
            commands::l2nudge::run(&iface, &station, station_ip, gw, r6)?;
        }

        Commands::UpdateSettings => commands::update_settings::run(cli.db).await?,

        #[cfg(feature = "wifi-ap")]
        Commands::WifiEvent { iface, mac, keyid } => {
            commands::wifi::event(cli.db, iface, mac, keyid).await?;
        }

        #[cfg(feature = "uci-import")]
        Commands::ImportXml { flavor, args } => {
            let f = commands::import_xml::Flavor::parse(&flavor)?;
            commands::import_xml::run(args.options(cli.db, f)).await?;
        }
        #[cfg(feature = "uci-import")]
        Commands::ImportPfsense { args } => {
            let f = Some(commands::import_xml::Flavor::Pfsense);
            commands::import_xml::run(args.options(cli.db, f)).await?;
        }
        #[cfg(feature = "uci-import")]
        Commands::ImportOpnsense { args } => {
            let f = Some(commands::import_xml::Flavor::Opnsense);
            commands::import_xml::run(args.options(cli.db, f)).await?;
        }
        #[cfg(feature = "uci-import")]
        Commands::ImportUci {
            input,
            ssh,
            dry_run,
            map,
            ddns_disabled,
        } => {
            commands::import_uci::run(cli.db, input, ssh, dry_run, map, ddns_disabled).await?;
        }

        Commands::Ztp { bootstrap, force } => {
            commands::ztp::run(cli.db, bootstrap, force).await?;
        }

        Commands::Applyd { socket, group } => {
            applyd::run(cli.db, socket, group).await?;
        }

        Commands::Config { action } => {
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
                    commands::generations::list(cli.db.as_deref(), json).await?
                }
                ConfigCommands::Show {
                    id,
                    json,
                    include_secrets,
                } => {
                    commands::generations::show(cli.db.as_deref(), id, json, include_secrets)
                        .await?
                }
                ConfigCommands::Diff { from, to, json } => {
                    commands::generations::diff(cli.db.as_deref(), from, to, json).await?
                }
                ConfigCommands::Rollback { id, confirm_in } => {
                    apply::rollback(id, plain(cli.db), confirm_in).await?
                }
                ConfigCommands::Pin { id, unpin } => {
                    commands::generations::pin(cli.db.as_deref(), id, unpin).await?
                }
                ConfigCommands::Confirm => {
                    commands::generations::confirm(cli.db.as_deref()).await?
                }
                ConfigCommands::RevertNow => {
                    commands::generations::revert_now(cli.db.as_deref()).await?
                }
                ConfigCommands::Pending => {
                    commands::generations::pending(cli.db.as_deref()).await?
                }
                ConfigCommands::Export {
                    output,
                    declarative,
                    include_secrets,
                } => {
                    if declarative {
                        commands::generations::export_declarative(
                            cli.db.as_deref(),
                            output.as_deref(),
                            include_secrets,
                        )
                        .await?
                    } else {
                        apply::export(cli.db.as_deref(), output.as_deref()).await?
                    }
                }
                ConfigCommands::Import {
                    file,
                    no_apply,
                    dry_run,
                    confirm_in,
                } => apply::import(&file, !no_apply, dry_run, confirm_in, plain(cli.db)).await?,
            }
        }

        #[cfg(feature = "plugins")]
        Commands::Plugin { action } => match action {
            PluginCommands::Keygen { out } => commands::plugin::keygen(&out)?,
            PluginCommands::Pack { dir, key, out } => commands::plugin::pack(&dir, &key, &out)?,
            PluginCommands::Verify { bundle, public } => {
                commands::plugin::verify(&bundle, &public)?
            }
        },

        #[cfg(feature = "gitops")]
        Commands::Gitops { action } => match action {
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
                        db: cli.db,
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
                    db: cli.db,
                    bootstrap,
                    state_dir,
                    repo: None,
                })
                .await?
            }
        },

        Commands::Relay { action } => match action {
            RelayCommands::Show => commands::relay::show(cli.db).await?,
            RelayCommands::Set {
                interface,
                public_address,
                mode,
                forwards,
                host_wan_interface,
                host_tunnel_interface,
            } => {
                commands::relay::set(
                    cli.db,
                    interface,
                    public_address,
                    mode,
                    forwards,
                    host_wan_interface,
                    host_tunnel_interface,
                )
                .await?
            }
            RelayCommands::HostConfig => commands::relay::host_config(cli.db).await?,
            RelayCommands::Status => commands::relay::status(cli.db).await?,
        },

        Commands::Ipdb { action } => match action {
            IpdbCommands::Update { force } => commands::ipdb::update(cli.db, force).await?,
            IpdbCommands::Status => commands::ipdb::status(cli.db).await?,
        },
        Commands::Update { action } => match action.unwrap_or(UpdateCommands::Status) {
            UpdateCommands::Channel {
                set,
                mirror,
                binhost,
            } => commands::update::channel(cli.db.as_deref(), set, mirror, binhost).await?,
            UpdateCommands::Configure => commands::update::configure(cli.db.as_deref()).await?,
            UpdateCommands::Check { no_sync } => {
                commands::update::job(cli.db.as_deref(), "update_check", !no_sync, "world").await?
            }
            UpdateCommands::Apply { scope } => {
                commands::update::job(cli.db.as_deref(), "update_apply", false, &scope).await?
            }
            UpdateCommands::Status => commands::update::full_status(cli.db.as_deref()).await?,
            UpdateCommands::Settings => commands::update::settings(cli.db.as_deref()).await?,
            UpdateCommands::Tracks => commands::update::tracks(cli.db.as_deref()).await?,
            UpdateCommands::Set {
                track,
                updates,
                window,
                restart_in_window,
            } => {
                commands::update::set(cli.db.as_deref(), track, updates, window, restart_in_window)
                    .await?
            }
        },

        Commands::Autoupdate { action } => match action {
            AutoupdateCommands::Run { now } => {
                let rc = commands::autoupdate::run(cli.db.as_deref(), now).await?;
                if rc != 0 {
                    std::process::exit(rc);
                }
            }
            AutoupdateCommands::Status => commands::autoupdate::status(cli.db.as_deref()).await?,
            AutoupdateCommands::Plan => commands::autoupdate::plan(cli.db.as_deref()).await?,
            AutoupdateCommands::Health => commands::autoupdate::health(cli.db.as_deref()).await?,
            AutoupdateCommands::Recover { boot } => {
                let rc = commands::autoupdate::recover(cli.db.as_deref(), boot).await?;
                if rc != 0 {
                    std::process::exit(rc);
                }
            }
            AutoupdateCommands::Confirm => {
                let rc = commands::autoupdate::confirm(cli.db.as_deref()).await?;
                if rc != 0 {
                    std::process::exit(rc);
                }
            }
            AutoupdateCommands::Ha { peer_key, soak_min } => {
                commands::autoupdate::ha_settings(cli.db.as_deref(), peer_key, soak_min).await?
            }
        },

        Commands::CaptivePortal { action } => match action {
            CaptivePortalCommands::Serve { addr, interface } => {
                captiveportal::handle_captiveportal_command(addr, interface).await?;
            }
        },

        Commands::Status { detailed } => {
            status::handle_status(detailed, cli.db).await?;
        }

        Commands::Daemon { bind } => {
            daemon::handle_daemon(bind, cli.config).await?;
        }

        Commands::Deploy { file } => {
            deploy::handle_deploy(file, cli.db.clone()).await?;
        }

        Commands::Validate { file } => {
            validate::handle_validate(file).await?;
        }

        Commands::Metrics { action } => {
            metrics::handle_metrics_command(action, cli.config).await?;
        }
    }

    Ok(())
}
