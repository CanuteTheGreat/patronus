// area-order: 60
// area-cfg: feature = "uci-import"
//! `patronus import`: command definitions and dispatch (registered by build.rs).

use clap::Subcommand;
use crate::Ctx;
use crate::commands::{self};
use std::path::PathBuf;

/// Arguments shared by `import-xml`, `import-pfsense` and `import-opnsense`.
#[cfg(feature = "uci-import")]
#[derive(clap::Args)]
pub struct ImportXmlArgs {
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

/// `import xml`: the product can be named or read from the file.
#[cfg(feature = "uci-import")]
#[derive(clap::Args)]
pub struct XmlAnyArgs {
    /// Product of the file (auto reads it from the root element)
    #[arg(long, default_value = "auto")]
    flavor: String,
    #[command(flatten)]
    args: ImportXmlArgs,
}

/// The arguments of the OpenWrt import.
#[cfg(feature = "uci-import")]
#[derive(clap::Args)]
pub struct UciArgs {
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
}

#[derive(Subcommand)]
#[allow(clippy::enum_variant_names)]
pub enum Cmd {
    /// Take over the configuration of another router (pfSense, OPNsense, OpenWrt)
    Import {
        #[command(subcommand)]
        what: ImportCmd,
    },
    /// Import a pfSense or OPNsense config.xml (dry run unless --apply or --stage)
    #[command(name = "import-xml")]
    ImportXml(XmlAnyArgs),
    /// Import a pfSense config.xml (same as `import-xml --flavor pfsense`)
    #[command(name = "import-pfsense")]
    ImportPfsense(ImportXmlArgs),
    /// Import an OPNsense config.xml (same as `import-xml --flavor opnsense`)
    #[command(name = "import-opnsense")]
    ImportOpnsense(ImportXmlArgs),
    /// Import an OpenWrt UCI config (a `sysupgrade -b` tarball or a directory
    /// with etc/config/*) into the config store. Review with `patronus apply
    /// --dry-run`.
    #[command(name = "import-uci")]
    ImportUci(UciArgs),
}

/// The new, grouped names of the four imports.
#[derive(Subcommand)]
pub enum ImportCmd {
    /// Import a pfSense or OPNsense config.xml (dry run unless --apply or --stage)
    Xml(XmlAnyArgs),
    /// Import a pfSense config.xml (same as `import xml --flavor pfsense`)
    Pfsense(ImportXmlArgs),
    /// Import an OPNsense config.xml (same as `import xml --flavor opnsense`)
    Opnsense(ImportXmlArgs),
    /// Import an OpenWrt UCI config (a `sysupgrade -b` tarball or a directory
    /// with etc/config/*) into the config store. Review with `patronus apply
    /// --dry-run`.
    Uci(UciArgs),
}

async fn xml(db: Option<PathBuf>, a: XmlAnyArgs) -> anyhow::Result<()> {
    let f = commands::import_xml::Flavor::parse(&a.flavor)?;
    commands::import_xml::run(a.args.options(db, f)).await
}

async fn xml_flavor(
    db: Option<PathBuf>,
    args: ImportXmlArgs,
    f: commands::import_xml::Flavor,
) -> anyhow::Result<()> {
    commands::import_xml::run(args.options(db, Some(f))).await
}

async fn uci(db: Option<PathBuf>, a: UciArgs) -> anyhow::Result<()> {
    commands::import_uci::run(db, a.input, a.ssh, a.dry_run, a.map, a.ddns_disabled).await
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    use commands::import_xml::Flavor;
    match cmd {
        Cmd::ImportXml(a) | Cmd::Import { what: ImportCmd::Xml(a) } => xml(ctx.db, a).await?,
        Cmd::ImportPfsense(a) | Cmd::Import { what: ImportCmd::Pfsense(a) } => {
            xml_flavor(ctx.db, a, Flavor::Pfsense).await?
        }
        Cmd::ImportOpnsense(a) | Cmd::Import { what: ImportCmd::Opnsense(a) } => {
            xml_flavor(ctx.db, a, Flavor::Opnsense).await?
        }
        Cmd::ImportUci(a) | Cmd::Import { what: ImportCmd::Uci(a) } => uci(ctx.db, a).await?,
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[crate::help::H] = &[
    crate::help::H("import", crate::help::UPD, "Take over the settings of another router", "patronus import xml config.xml\npatronus import uci backup.tar.gz --dry-run"),
    crate::help::H("import xml", "", "Read a pfSense or OPNsense config.xml", "patronus import xml config.xml\npatronus import xml config.xml --apply"),
    crate::help::H("import pfsense", "", "Read a pfSense config.xml", "patronus import pfsense config.xml --map wan=enp0s2"),
    crate::help::H("import opnsense", "", "Read an OPNsense config.xml", "patronus import opnsense config.xml --stage"),
    crate::help::H("import uci", "", "Read an OpenWrt configuration (file, folder or ssh)", "patronus import uci backup.tar.gz --dry-run\npatronus import uci --ssh root@192.0.2.1"),
    crate::help::H("import-xml", crate::help::OLD, "Old name of `patronus import xml`", "patronus import-xml config.xml"),
    crate::help::H("import-pfsense", crate::help::OLD, "Old name of `patronus import pfsense`", "patronus import-pfsense config.xml"),
    crate::help::H("import-opnsense", crate::help::OLD, "Old name of `patronus import opnsense`", "patronus import-opnsense config.xml"),
    crate::help::H("import-uci", crate::help::OLD, "Old name of `patronus import uci`", "patronus import-uci backup.tar.gz --dry-run"),
];
