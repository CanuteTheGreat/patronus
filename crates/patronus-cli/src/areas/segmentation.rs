// area-order: 425
// area-cfg: feature = "segmentation"
//! `patronus segmentation`: command definitions and dispatch (registered by build.rs).
//! The web page "Device groups" (segmentation) does the same through `patronus_network::seg_ops`.

use crate::commands::{self, netout};
use crate::Ctx;
use clap::{ArgAction, Subcommand};
use patronus_config::seg;
#[cfg(feature = "wifi-ap")]
use patronus_config::seg_wifi;

#[derive(Subcommand)]
pub enum Cmd {
    /// Device groups: who may talk to whom on your networks
    Segmentation {
        #[command(subcommand)]
        action: SegCommands,
    },
}

#[derive(Subcommand)]
pub enum SegCommands {
    /// Show groups, devices, links, services and what is enforced
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Show the firewall rules that device groups would load (nothing is applied)
    Preview {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Switch isolation on or off for one network
    Segment {
        #[command(subcommand)]
        action: SegmentCommands,
    },
    /// Groups of devices (home, quarantine and your own)
    Group {
        #[command(subcommand)]
        action: GroupCommands,
    },
    /// Links: two groups that may talk to each other
    Link {
        #[command(subcommand)]
        action: LinkCommands,
    },
    /// Services: one-way rules that let one group or device reach another
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
    /// Devices: enrol, move, revoke, give time
    Device {
        #[command(subcommand)]
        action: DeviceCommands,
    },
    /// DNS policies: filter the names a device or group may look up
    #[cfg(feature = "dns-server")]
    Dns {
        #[command(subcommand)]
        action: DnsCommands,
    },
    /// Time limits: daily minutes and weekly windows for devices or groups
    Time {
        #[command(subcommand)]
        action: TimeCommands,
    },
    /// Wi-Fi networks and a private passphrase for each device
    #[cfg(feature = "wifi-ap")]
    Wifi {
        #[command(subcommand)]
        action: WifiCommands,
    },
}

#[derive(Subcommand)]
pub enum SegmentCommands {
    /// Switch isolation on or off for a network (on adopts today's devices into home)
    Set {
        /// @lan, @optN or a device name (see `patronus segmentation show`)
        segment: String,
        /// Isolate the devices on the network from each other (true or false)
        #[arg(long, action = ArgAction::Set)]
        enabled: bool,
        /// Switching on: do not put the devices already on the network into the group home
        #[arg(long)]
        no_adopt: bool,
    },
}

#[derive(Subcommand)]
pub enum GroupCommands {
    /// List the groups
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a group and apply it
    Add {
        /// Group name: a-z 0-9 _ - (at most 32)
        name: String,
        /// Free text shown in the list
        #[arg(long)]
        description: Option<String>,
        /// Devices of the group may talk to each other (true or false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        intra: bool,
        /// Internet access of the group
        #[arg(long, default_value = "allow", value_parser = clap::builder::PossibleValuesParser::new(seg::INTERNET_MODES))]
        internet: String,
        /// Devices of the group reach only DHCP, DNS and ping (true or false)
        #[arg(long, default_value_t = false, action = ArgAction::Set)]
        quarantine: bool,
    },
    /// Change a group and apply it
    ///
    /// Only the options you give change.
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true).args(["name","description","intra","internet","quarantine"])))]
    Edit {
        /// Group id (see `patronus segmentation group list`)
        id: i64,
        /// New name
        #[arg(long)]
        name: Option<String>,
        /// Free text shown in the list ("" = none)
        #[arg(long)]
        description: Option<String>,
        /// Devices of the group may talk to each other (true or false)
        #[arg(long, action = ArgAction::Set)]
        intra: Option<bool>,
        /// Internet access of the group
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(seg::INTERNET_MODES))]
        internet: Option<String>,
        /// Devices of the group reach only DHCP, DNS and ping (true or false)
        #[arg(long, action = ArgAction::Set)]
        quarantine: Option<bool>,
    },
    /// Delete a group and apply
    Delete {
        /// Group id (see `patronus segmentation group list`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum LinkCommands {
    /// List the links
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Let two groups talk to each other and apply
    Add {
        /// First group name
        a: String,
        /// Second group name
        b: String,
    },
    /// Remove a link and apply
    Delete {
        /// Link id (see `patronus segmentation link list`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum ServiceCommands {
    /// List the services
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Let one group or device reach a port of another, one way, and apply
    Add {
        /// Service name: a-z 0-9 _ - (at most 32)
        name: String,
        /// Who connects: group:<name> or device:<name>
        #[arg(long)]
        from: String,
        /// Who is reached: group:<name> or device:<name>
        #[arg(long)]
        to: String,
        /// Protocol
        #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(seg::SERVICE_PROTOS))]
        proto: String,
        /// Ports, for example 443 or 80,8000-8010
        #[arg(long)]
        ports: String,
        /// Switch the rule on (true or false)
        #[arg(long, default_value_t = true, action = ArgAction::Set)]
        enabled: bool,
    },
    /// Delete a service and apply
    Delete {
        /// Service id (see `patronus segmentation service list`)
        id: i64,
    },
}

#[derive(Subcommand)]
pub enum DeviceCommands {
    /// List the devices
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Enrol a device and apply it
    Add {
        /// Device name: a-z 0-9 _ - (at most 32)
        name: String,
        /// MAC address, aa:bb:cc:dd:ee:ff
        #[arg(long)]
        mac: Option<String>,
        /// Group of the device
        #[arg(long, default_value = seg::GROUP_HOME)]
        group: String,
        /// How the device is connected
        #[arg(long, default_value = seg::DEFAULT_KIND, value_parser = clap::builder::PossibleValuesParser::new(seg::DEVICE_KINDS))]
        kind: String,
        /// @lan, @optN or a device name of the network it is on
        #[arg(long, default_value = seg::DEFAULT_SEGMENT)]
        segment: String,
        /// Fixed IPv4 address [default: one is chosen]
        #[arg(long)]
        ip4: Option<String>,
        /// Free text shown in the list
        #[arg(long)]
        note: Option<String>,
    },
    /// Rename a device, move it to another group or change its note, and apply
    ///
    /// Only the options you give change.
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true).args(["name","group","note"])))]
    Edit {
        /// Device id (see `patronus segmentation device list`)
        id: i64,
        /// New name
        #[arg(long)]
        name: Option<String>,
        /// New group
        #[arg(long)]
        group: Option<String>,
        /// New note
        #[arg(long)]
        note: Option<String>,
    },
    /// Cut a device off at once (it keeps its record) and apply
    Revoke {
        /// Device id (see `patronus segmentation device list`)
        id: i64,
    },
    /// Delete a device and apply
    Delete {
        /// Device id (see `patronus segmentation device list`)
        id: i64,
    },
    /// List the hosts seen on the network that are not devices yet
    Discovered {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Make a host seen on the network a device, and apply
    Adopt {
        /// MAC address of the host (see `patronus segmentation device discovered`)
        mac: String,
        /// Device name [default: its host name]
        #[arg(long)]
        name: Option<String>,
        /// Group of the device
        #[arg(long, default_value = seg::GROUP_HOME)]
        group: String,
        /// @lan, @optN or a device name [default: the network its address is on]
        #[arg(long)]
        segment: Option<String>,
    },
    /// Give a device more time today (its time limit must be set)
    Bonus {
        /// Device id (see `patronus segmentation device list`)
        id: i64,
        /// Extra minutes today (1 to 1440)
        minutes: i64,
    },
}

#[cfg(feature = "dns-server")]
#[derive(Subcommand)]
pub enum DnsCommands {
    /// Policies: what names are blocked, allowed or answered differently
    Policy {
        #[command(subcommand)]
        action: DnsPolicyCommands,
    },
    /// Rules of a policy: one name blocked, allowed or answered with an address
    Rule {
        #[command(subcommand)]
        action: DnsRuleCommands,
    },
    /// Attach a policy to a group or a device (or take it off)
    Assign {
        /// group or device
        #[arg(value_parser = clap::builder::PossibleValuesParser::new(patronus_network::seg_dns::ASSIGN_KINDS))]
        kind: String,
        /// Id of the group or device
        id: i64,
        /// Policy id (see `patronus segmentation dns policy list`)
        #[arg(long, conflicts_with = "none", required_unless_present = "none")]
        policy: Option<i64>,
        /// Take the policy off
        #[arg(long)]
        none: bool,
    },
    /// Show the query log file, the devices that are filtered and the resolver
    Status {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Show the logged DNS queries of the devices that have logging on
    Log {
        /// Only this device id
        #[arg(long)]
        device: Option<i64>,
        /// Only names that contain this text
        #[arg(long)]
        query: Option<String>,
        /// Only blocked queries
        #[arg(long)]
        blocked: bool,
        /// Newest first, at most this many
        #[arg(long, default_value_t = 100)]
        limit: i64,
        /// text (default), json or csv
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(["text", "json", "csv"]))]
        output: String,
    },
    /// Delete the logged DNS queries
    LogClear {
        /// Only this device id [default: every device]
        #[arg(long)]
        device: Option<i64>,
    },
}

#[cfg(feature = "dns-server")]
#[derive(Subcommand)]
pub enum DnsPolicyCommands {
    /// List the policies with their rules and who uses them
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a policy and apply it
    Add(DnsPolicyArgs),
    /// Change a policy and apply it
    ///
    /// Only the options you give change.
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true).args(["name","description","block_mode","blocklist_urls","family","log_queries","log_retention_days","lists_mode","use_allow","lists"])))]
    Edit {
        /// Policy id (see `patronus segmentation dns policy list`)
        id: i64,
        #[command(flatten)]
        args: DnsPolicyArgs,
    },
    /// Delete a policy (devices that used it lose it) and apply
    Delete {
        /// Policy id (see `patronus segmentation dns policy list`)
        id: i64,
    },
}

#[cfg(feature = "dns-server")]
#[derive(clap::Args)]
pub struct DnsPolicyArgs {
    /// Policy name: a-z 0-9 _ - (at most 32) [required when adding]
    #[arg(long)]
    pub name: Option<String>,
    /// Free text shown in the list
    #[arg(long)]
    pub description: Option<String>,
    /// What a blocked name answers
    #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(patronus_network::seg_dns::BLOCK_MODES))]
    pub block_mode: Option<String>,
    /// Extra block lists (addresses of lists), separated by commas or spaces
    #[arg(long)]
    pub blocklist_urls: Option<String>,
    /// Family filter: adult sites blocked, safe search on (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub family: Option<bool>,
    /// Log the queries of the devices (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub log_queries: Option<bool>,
    /// Days to keep the log (1 to 365)
    #[arg(long)]
    pub log_retention_days: Option<i64>,
    /// Which lists apply: global (the Filter lists selection), none or custom
    #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(patronus_network::seg_dns::LISTS_MODES))]
    pub lists_mode: Option<String>,
    /// The global allow list applies (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub use_allow: Option<bool>,
    /// Names of the lists of a custom policy, separated by commas
    #[arg(long, value_delimiter = ',')]
    pub lists: Option<Vec<String>>,
}

#[cfg(feature = "dns-server")]
#[derive(Subcommand)]
pub enum DnsRuleCommands {
    /// Add a rule to a policy and apply it
    Add {
        /// Policy id (see `patronus segmentation dns policy list`)
        policy: i64,
        /// What the rule does
        #[arg(value_parser = clap::builder::PossibleValuesParser::new(patronus_network::seg_dns::RULE_ACTIONS))]
        action: String,
        /// The name, for example ads.example.com
        domain: String,
        /// The address to answer with (override only)
        #[arg(long)]
        address: Option<String>,
    },
    /// Delete a rule from a policy and apply
    Delete {
        /// Policy id (see `patronus segmentation dns policy list`)
        policy: i64,
        /// Rule id (see `patronus segmentation dns policy list`)
        rule: i64,
    },
}

#[derive(Subcommand)]
pub enum TimeCommands {
    /// Policies: daily minutes and the hours of the week a device may be online
    Policy {
        #[command(subcommand)]
        action: TimePolicyCommands,
    },
    /// Attach a policy to a group or a device (or take it off)
    Assign {
        /// group or device
        #[arg(value_parser = clap::builder::PossibleValuesParser::new(seg::ASSIGN_KINDS))]
        kind: String,
        /// Id of the group or device
        id: i64,
        /// Policy id (see `patronus segmentation time policy list`)
        #[arg(long, conflicts_with = "none", required_unless_present = "none")]
        policy: Option<i64>,
        /// Take the policy off
        #[arg(long)]
        none: bool,
    },
}

#[derive(Subcommand)]
pub enum TimePolicyCommands {
    /// List the policies, who uses them and the time each limited device has used today
    List {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Add a policy and apply it
    Add(TimePolicyArgs),
    /// Change a policy and apply it
    ///
    /// Only the options you give change.
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true).args(["name","description","daily_limit_minutes","reset_hour","active_bytes_per_min","allow_dns","grace_minutes","windows","clear_windows"])))]
    Edit {
        /// Policy id (see `patronus segmentation time policy list`)
        id: i64,
        #[command(flatten)]
        args: TimePolicyArgs,
    },
    /// Delete a policy (its devices become unlimited) and apply
    Delete {
        /// Policy id (see `patronus segmentation time policy list`)
        id: i64,
    },
}

#[derive(clap::Args)]
pub struct TimePolicyArgs {
    /// Policy name: a-z 0-9 _ - (at most 32) [required when adding]
    #[arg(long)]
    pub name: Option<String>,
    /// Free text shown in the list
    #[arg(long)]
    pub description: Option<String>,
    /// Minutes online per day (1 to 1440, 0 = no limit)
    #[arg(long)]
    pub daily_limit_minutes: Option<i64>,
    /// Hour of the day (0 to 23) when the day's minutes start again
    #[arg(long, help = format!("Hour of the day (0 to 23) when the day's minutes start again [default: {}]", patronus_firewall::seg_time::DEFAULT_RESET_HOUR))]
    pub reset_hour: Option<i64>,
    /// Bytes per minute that count as being online
    #[arg(long, help = format!("Bytes per minute that count as being online [default: {}]", patronus_firewall::seg_time::DEFAULT_ACTIVE_BYTES_PER_MIN))]
    pub active_bytes_per_min: Option<i64>,
    /// Names can still be looked up when the time is up (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub allow_dns: Option<bool>,
    /// Minutes of warning before the time is up (0 to 120)
    #[arg(long, help = format!("Minutes of warning before the time is up (0 to 120) [default: {}]", patronus_firewall::seg_time::DEFAULT_GRACE_MINUTES))]
    pub grace_minutes: Option<i64>,
    /// An allowed window: days@HH:MM-HH:MM, e.g. mon,tue,wed@15:00-19:00 (repeat for more)
    #[arg(long = "window")]
    pub windows: Vec<String>,
    /// Remove every window (the device may be online at any hour)
    #[arg(long, conflicts_with = "windows")]
    pub clear_windows: bool,
}

#[cfg(feature = "wifi-ap")]
#[derive(Subcommand)]
pub enum WifiCommands {
    /// Show the Wi-Fi networks, the device passphrases and the radios
    Show {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Show the devices connected to the Wi-Fi right now
    Stations {
        /// text (default) or json
        #[arg(short, long, default_value = "text", value_parser = clap::builder::PossibleValuesParser::new(netout::FORMATS))]
        output: String,
    },
    /// Wi-Fi networks that give each device its own passphrase
    Network {
        #[command(subcommand)]
        action: WifiNetworkCommands,
    },
    /// Devices with their own Wi-Fi passphrase
    Device {
        #[command(subcommand)]
        action: WifiDeviceCommands,
    },
    /// The passphrase of one device on one network
    Credential {
        #[command(subcommand)]
        action: WifiCredentialCommands,
    },
}

#[cfg(feature = "wifi-ap")]
#[derive(Subcommand)]
pub enum WifiNetworkCommands {
    /// Add a Wi-Fi network and apply it
    Add(WifiNetworkArgs),
    /// Change a Wi-Fi network and apply it
    ///
    /// Only the options you give change.
    #[command(group(clap::ArgGroup::new("what").required(true).multiple(true).args(["name","interface","ssid","band","channel","country","security","segment","unknown_policy","enabled"])))]
    Edit {
        /// Network id (see `patronus segmentation wifi show`)
        id: i64,
        #[command(flatten)]
        args: WifiNetworkArgs,
    },
    /// Delete a Wi-Fi network and apply
    Delete {
        /// Network id (see `patronus segmentation wifi show`)
        id: i64,
    },
    /// Check the automatic channel of a network again now
    RecheckChannel {
        /// Network id (see `patronus segmentation wifi show`)
        id: i64,
    },
    /// The shared secret that unknown devices use to join a network that enrols them
    EnrolSecret {
        #[command(subcommand)]
        action: EnrolSecretCommands,
    },
}

#[cfg(feature = "wifi-ap")]
#[derive(clap::Args)]
pub struct WifiNetworkArgs {
    /// Network name: a-z 0-9 _ - (at most 32) [required when adding]
    #[arg(long)]
    pub name: Option<String>,
    /// The radio, for example wlan0 [required when adding]
    #[arg(long)]
    pub interface: Option<String>,
    /// The name devices see when they look for the network [required when adding]
    #[arg(long)]
    pub ssid: Option<String>,
    /// Radio band
    #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(seg_wifi::BANDS))]
    pub band: Option<String>,
    /// A channel number, or auto (measured and re-checked every night) [default: auto]
    #[arg(long)]
    pub channel: Option<String>,
    /// Two capital letters, for example DE
    #[arg(long, help = format!("Country code, two capital letters [default: {}]", seg_wifi::DEFAULT_COUNTRY))]
    pub country: Option<String>,
    /// Passphrase kind of the devices
    #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(seg_wifi::SECURITIES))]
    pub security: Option<String>,
    /// @lan, @optN or a device name that the Wi-Fi joins
    #[arg(long)]
    pub segment: Option<String>,
    /// A device that joins without being known: refused, or quarantined behind a shared secret
    #[arg(long, value_parser = clap::builder::PossibleValuesParser::new(seg_wifi::UNKNOWN_POLICIES))]
    pub unknown_policy: Option<String>,
    /// Switch the network on (true or false)
    #[arg(long, action = ArgAction::Set)]
    pub enabled: Option<bool>,
}

#[cfg(feature = "wifi-ap")]
#[derive(Subcommand)]
pub enum EnrolSecretCommands {
    /// Show the shared secret of a network (it is written to the audit log)
    Reveal {
        /// Network id (see `patronus segmentation wifi show`)
        id: i64,
        /// Print the secret (without it the command only says whether there is one)
        #[arg(long)]
        show: bool,
    },
    /// Make a new shared secret (the old one stops working) and print it once
    Rotate {
        /// Network id (see `patronus segmentation wifi show`)
        id: i64,
    },
}

#[cfg(feature = "wifi-ap")]
#[derive(Subcommand)]
pub enum WifiDeviceCommands {
    /// Enrol a device with its own passphrase and print the passphrase once
    Add {
        /// Device name: a-z 0-9 _ - (at most 32)
        name: String,
        /// Wi-Fi network name (see `patronus segmentation wifi show`)
        #[arg(long)]
        network: String,
        /// MAC address [default: learned when the device first joins]
        #[arg(long)]
        mac: Option<String>,
        /// Group of the device
        #[arg(long, default_value = seg::GROUP_HOME)]
        group: String,
        /// Fixed IPv4 address [default: one is chosen]
        #[arg(long)]
        ip4: Option<String>,
        /// Free text shown in the list
        #[arg(long)]
        note: Option<String>,
    },
    /// Give a device a new passphrase and print it once
    Rotate {
        /// Device id (see `patronus segmentation device list`)
        id: i64,
        /// Minutes the old passphrase keeps working (0 to 10080)
        #[arg(long, default_value_t = 0)]
        grace_minutes: i64,
    },
}

#[cfg(feature = "wifi-ap")]
#[derive(Subcommand)]
pub enum WifiCredentialCommands {
    /// Stop a passphrase from working and apply
    Revoke {
        /// Credential id (see `patronus segmentation wifi show`)
        id: i64,
    },
    /// Show a stored passphrase (it is written to the audit log)
    Reveal {
        /// Credential id (see `patronus segmentation wifi show`)
        id: i64,
        /// Print the passphrase
        #[arg(long)]
        show: bool,
    },
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Segmentation { action } => commands::segmentation::run(action, ctx.db).await,
    }
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("segmentation", crate::help::NET, "Keep groups of devices apart on your networks", "patronus segmentation show\npatronus segmentation group list"),
    crate::help::H("segmentation show", "", "Show groups, devices, links, services and what is enforced", "patronus segmentation show"),
    crate::help::H("segmentation preview", "", "Show the firewall rules without loading them", "patronus segmentation preview"),
    crate::help::H("segmentation segment", "", "Switch isolation on or off for one network", "patronus segmentation segment set @lan --enabled true"),
    crate::help::H("segmentation segment set", "", "Switch isolation on or off for one network", "patronus segmentation segment set @lan --enabled true"),
    crate::help::H("segmentation group", "", "Work with groups of devices", "patronus segmentation group list"),
    crate::help::H("segmentation group list", "", "List the groups", "patronus segmentation group list"),
    crate::help::H("segmentation group add", "", "Add a group", "patronus segmentation group add kids --internet deny"),
    crate::help::H("segmentation group edit", "", "Change a group", "patronus segmentation group edit 3 --internet allow"),
    crate::help::H("segmentation group delete", "", "Delete a group", "patronus segmentation group delete 3"),
    crate::help::H("segmentation link", "", "Work with links between two groups", "patronus segmentation link list"),
    crate::help::H("segmentation link list", "", "List the links", "patronus segmentation link list"),
    crate::help::H("segmentation link add", "", "Let two groups talk to each other", "patronus segmentation link add home guests"),
    crate::help::H("segmentation link delete", "", "Remove a link", "patronus segmentation link delete 2"),
    crate::help::H("segmentation service", "", "Work with one-way service rules", "patronus segmentation service list"),
    crate::help::H("segmentation service list", "", "List the services", "patronus segmentation service list"),
    crate::help::H("segmentation service add", "", "Let one group or device reach a port of another", "patronus segmentation service add printing --from group:home --to device:printer --proto tcp --ports 631,9100"),
    crate::help::H("segmentation service delete", "", "Delete a service", "patronus segmentation service delete 4"),
    crate::help::H("segmentation device", "", "Work with devices", "patronus segmentation device list"),
    crate::help::H("segmentation device list", "", "List the devices", "patronus segmentation device list"),
    crate::help::H("segmentation device add", "", "Enrol a device", "patronus segmentation device add tv --mac aa:bb:cc:00:11:22 --group home"),
    crate::help::H("segmentation device edit", "", "Rename a device, move it or change its note", "patronus segmentation device edit 5 --group kids"),
    crate::help::H("segmentation device revoke", "", "Cut a device off at once", "patronus segmentation device revoke 5"),
    crate::help::H("segmentation device delete", "", "Delete a device", "patronus segmentation device delete 5"),
    crate::help::H("segmentation device discovered", "", "List the hosts on the network that are not devices yet", "patronus segmentation device discovered"),
    crate::help::H("segmentation device adopt", "", "Make a host seen on the network a device", "patronus segmentation device adopt aa:bb:cc:00:11:22 --name tv"),
    crate::help::H("segmentation device bonus", "", "Give a device more time today", "patronus segmentation device bonus 5 30"),
    crate::help::H("segmentation dns", "", "Work with DNS policies", "patronus segmentation dns policy list"),
    crate::help::H("segmentation dns policy", "", "Work with the policies", "patronus segmentation dns policy list"),
    crate::help::H("segmentation dns policy list", "", "List the policies with their rules and users", "patronus segmentation dns policy list"),
    crate::help::H("segmentation dns policy add", "", "Add a DNS policy", "patronus segmentation dns policy add --name kids --family true"),
    crate::help::H("segmentation dns policy edit", "", "Change a DNS policy", "patronus segmentation dns policy edit 4 --log-queries true"),
    crate::help::H("segmentation dns policy delete", "", "Delete a DNS policy", "patronus segmentation dns policy delete 4"),
    crate::help::H("segmentation dns rule", "", "Work with the rules of a policy", "patronus segmentation dns rule add 4 block ads.example.com"),
    crate::help::H("segmentation dns rule add", "", "Block, allow or redirect one name in a policy", "patronus segmentation dns rule add 4 block ads.example.com"),
    crate::help::H("segmentation dns rule delete", "", "Delete a rule of a policy", "patronus segmentation dns rule delete 4 9"),
    crate::help::H("segmentation dns assign", "", "Attach a DNS policy to a group or a device", "patronus segmentation dns assign group 3 --policy 4"),
    crate::help::H("segmentation dns status", "", "Show the query log file and the filtered devices", "patronus segmentation dns status"),
    crate::help::H("segmentation dns log", "", "Show the logged DNS queries", "patronus segmentation dns log --blocked --limit 20"),
    crate::help::H("segmentation dns log-clear", "", "Delete the logged DNS queries", "patronus segmentation dns log-clear --device 5"),
    crate::help::H("segmentation time", "", "Work with time limits", "patronus segmentation time policy list"),
    crate::help::H("segmentation time policy", "", "Work with the policies", "patronus segmentation time policy list"),
    crate::help::H("segmentation time policy list", "", "List the time policies and their users", "patronus segmentation time policy list"),
    crate::help::H("segmentation time policy add", "", "Add a time policy", "patronus segmentation time policy add --name school --daily-limit-minutes 120 --window mon,tue,wed,thu,fri@15:00-20:00"),
    crate::help::H("segmentation time policy edit", "", "Change a time policy", "patronus segmentation time policy edit 2 --daily-limit-minutes 90"),
    crate::help::H("segmentation time policy delete", "", "Delete a time policy", "patronus segmentation time policy delete 2"),
    crate::help::H("segmentation time assign", "", "Attach a time policy to a group or a device", "patronus segmentation time assign device 5 --policy 2"),
    crate::help::H("segmentation wifi", "", "Work with Wi-Fi networks and device passphrases", "patronus segmentation wifi show"),
    crate::help::H("segmentation wifi show", "", "Show the Wi-Fi networks, passphrases and radios", "patronus segmentation wifi show"),
    crate::help::H("segmentation wifi stations", "", "Show the devices connected to the Wi-Fi now", "patronus segmentation wifi stations"),
    crate::help::H("segmentation wifi network", "", "Work with Wi-Fi networks", "patronus segmentation wifi show"),
    crate::help::H("segmentation wifi network add", "", "Add a Wi-Fi network", "patronus segmentation wifi network add --name home --interface wlan0 --ssid HomeNet"),
    crate::help::H("segmentation wifi network edit", "", "Change a Wi-Fi network", "patronus segmentation wifi network edit 1 --channel 36 --band 5g"),
    crate::help::H("segmentation wifi network delete", "", "Delete a Wi-Fi network", "patronus segmentation wifi network delete 1"),
    crate::help::H("segmentation wifi network recheck-channel", "", "Check the automatic channel again now", "patronus segmentation wifi network recheck-channel 1"),
    crate::help::H("segmentation wifi network enrol-secret", "", "Work with the shared secret of a network", "patronus segmentation wifi network enrol-secret rotate 1"),
    crate::help::H("segmentation wifi network enrol-secret reveal", "", "Show the shared secret of a network", "patronus segmentation wifi network enrol-secret reveal 1 --show"),
    crate::help::H("segmentation wifi network enrol-secret rotate", "", "Make a new shared secret and print it once", "patronus segmentation wifi network enrol-secret rotate 1"),
    crate::help::H("segmentation wifi device", "", "Work with devices that have their own passphrase", "patronus segmentation wifi device add phone --network home"),
    crate::help::H("segmentation wifi device add", "", "Enrol a device and print its passphrase once", "patronus segmentation wifi device add phone --network home"),
    crate::help::H("segmentation wifi device rotate", "", "Give a device a new passphrase and print it once", "patronus segmentation wifi device rotate 5 --grace-minutes 10"),
    crate::help::H("segmentation wifi credential", "", "Work with the passphrase of one device", "patronus segmentation wifi credential revoke 3"),
    crate::help::H("segmentation wifi credential revoke", "", "Stop a passphrase from working", "patronus segmentation wifi credential revoke 3"),
    crate::help::H("segmentation wifi credential reveal", "", "Show a stored passphrase", "patronus segmentation wifi credential reveal 3 --show"),
];
