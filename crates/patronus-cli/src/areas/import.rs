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

#[derive(Subcommand)]
#[allow(clippy::enum_variant_names)]
pub enum Cmd {
    /// Import an OpenWrt UCI config (a `sysupgrade -b` tarball or a directory
    /// with etc/config/*) into the config store. Review with `patronus apply
    /// --dry-run`.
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
    #[command(name = "import-pfsense")]
    ImportPfsense {
        #[command(flatten)]
        args: ImportXmlArgs,
    },
    /// Import an OPNsense config.xml (same as `import-xml --flavor opnsense`)
    #[command(name = "import-opnsense")]
    ImportOpnsense {
        #[command(flatten)]
        args: ImportXmlArgs,
    },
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
}

pub async fn run(cmd: Cmd, ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::ImportXml { flavor, args } => {
            let f = commands::import_xml::Flavor::parse(&flavor)?;
            commands::import_xml::run(args.options(ctx.db, f)).await?;
        }
        Cmd::ImportPfsense { args } => {
            let f = Some(commands::import_xml::Flavor::Pfsense);
            commands::import_xml::run(args.options(ctx.db, f)).await?;
        }
        Cmd::ImportOpnsense { args } => {
            let f = Some(commands::import_xml::Flavor::Opnsense);
            commands::import_xml::run(args.options(ctx.db, f)).await?;
        }
        Cmd::ImportUci {
            input,
            ssh,
            dry_run,
            map,
            ddns_disabled,
        } => {
            commands::import_uci::run(ctx.db, input, ssh, dry_run, map, ddns_disabled).await?;
        }
    }
    Ok(())
}
