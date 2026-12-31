//! `patronus import xml|pfsense|opnsense <config.xml>`: the command line side of the import of
//! another router's `config.xml`. Everything that reads the file, makes the plan, prints the
//! report and writes the store is `patronus_import` (shared with the web page's
//! `POST /api/system/config/import-xml`); this file only decides how the result is put live:
//! a dry run first, then `--stage` (write the store) or `--apply` (write and apply as a
//! configuration generation, with the usual revert-on-failure and `--confirm-in`).

use patronus_import::import_uci;
pub use patronus_import::import_xml::*;

use anyhow::{bail, Result};
use std::path::PathBuf;

pub struct Options {
    pub db: Option<PathBuf>,
    pub input: PathBuf,
    pub flavor: Option<Flavor>,
    pub maps: Vec<String>,
    pub apply: bool,
    pub stage: bool,
    pub confirm_in: Option<i64>,
}

pub async fn run(o: Options) -> Result<()> {
    let root = read_xml(&o.input)?;
    let flavor = choose_flavor(&root, o.flavor, &o.input.display().to_string(), "--flavor")?;
    let maps = import_uci::parse_maps(&o.maps)?;
    let plan = build_plan(&root, flavor, &maps)?;
    let write = o.apply || o.stage;
    print!("{}", render(&plan, !write));
    let store = super::apply::open_store(o.db.as_deref()).await;
    if !write {
        match &store {
            Ok(s) => match preview_diff(s, &plan).await {
                Ok(d) => print!("{d}"),
                Err(e) => println!("\n(no store diff: {e})"),
            },
            Err(e) => println!("\n(no store diff: could not open the store: {e})"),
        }
        println!("\ndry run: nothing was written. Add --apply to write the store and apply it (as a configuration generation), or --stage to only write the store.");
        return Ok(());
    }
    let store = store?;
    if o.confirm_in.is_some() {
        super::generations::require_watchdog().await?;
    }
    let before = store
        .export_json()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let prev = store
        .snapshot_kind(
            "cli",
            &format!("import of {} config.xml", flavor.name()),
            "import",
        )
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    println!("\nstore:");
    match apply(&store, &plan).await {
        Ok(lines) => {
            for l in lines {
                println!("  {l}");
            }
        }
        Err(e) => {
            store.import_json(&before).await.map_err(|e2| {
                anyhow::anyhow!("{e}; restoring the previous configuration failed too: {e2}")
            })?;
            bail!("{e} (nothing was imported, the previous configuration is back)");
        }
    }
    if !o.apply {
        store.close().await;
        println!(
            "\nstaged in the store; review with `patronus apply --dry-run`, then `patronus apply`"
        );
        return Ok(());
    }
    store.close().await;
    let opts = super::apply::ApplyOptions {
        db: o.db.clone(),
        bootstrap: None,
        phases: None,
        dry_run: false,
    };
    super::apply::apply_or_revert(opts, before).await?;
    let store = super::apply::open_store(o.db.as_deref()).await?;
    super::generations::arm(&store, prev, o.confirm_in).await?;
    store.close().await;
    Ok(())
}
