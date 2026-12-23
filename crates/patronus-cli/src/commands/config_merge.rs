//! `patronus config merge`: merge the shipped defaults of the new package
//! version into the live `/etc/patronus` files (docs/UPDATING.md).
//!
//! * `patronus config merge`             merge, back up, validate, replace atomically, remove the `._cfg` files it resolved
//! * `patronus config merge --dry-run`   the same, writing nothing: the report and the diff
//! * `patronus config merge --status`    the last merge (what the System page shows)
//! * `patronus config merge --revert`    restore the files from the backups the last merge took
//! * `patronus config merge --snapshot-base`  (pkg_preinst) record the defaults about to be replaced as the merge base
//!
//! Exit status: 0 done / nothing to do, 1 an error or a rejected (invalid) merge. Conflicts are reported, not errors.

use chrono::Utc;
use patronus_config::config_merge::{Mode, Outcome, Status};
use patronus_config::config_merge_files as files;
use std::path::Path;

pub struct Opts<'a> {
    pub dry_run: bool,
    pub revert: bool,
    pub status: bool,
    pub snapshot_base: bool,
    pub json: bool,
    pub quiet: bool,
    pub root: &'a Path,
    pub version: Option<String>,
}

fn version(o: &Opts) -> String {
    o.version
        .clone()
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
}

fn print(o: &Outcome, quiet: bool, diff: bool) {
    println!("{}", o.message);
    if quiet {
        return;
    }
    for a in &o.report.added {
        println!("  added      {a}");
    }
    for u in &o.report.updated {
        println!(
            "  updated    {} ({} -> {}, it still had the old default)",
            u.key, u.from, u.to
        );
    }
    for c in &o.report.conflicts {
        println!(
            "  CONFLICT   {}: yours {} kept; the default changed {} -> {} and was NOT applied",
            c.key, c.ours, c.base, c.theirs
        );
    }
    for r in &o.report.removed {
        println!(
            "  commented  {} ({}){}",
            r.key,
            r.value,
            if r.user_modified {
                ": your changed value is kept in the comment"
            } else {
                ""
            }
        );
    }
    if let Some(b) = &o.backup {
        println!("  backup     {b}");
    }
    for c in &o.removed_cfg {
        println!("  resolved   {c} removed");
    }
    if diff && !o.diff.is_empty() {
        println!("{}", o.diff);
    }
}

/// Import the old file values into the settings database before the files are merged.
async fn import_first(root: &Path) -> anyhow::Result<()> {
    let real = root == Path::new("/");
    let db = if real {
        patronus_config::store::default_db_path()
    } else {
        root.join("var/lib/patronus/config.db")
    };
    if !db.exists() {
        return Ok(());
    }
    let etc = root.join("etc/patronus");
    let store = super::apply::open_store(Some(&db)).await.map_err(|e| {
        anyhow::anyhow!(
            "the settings database {} cannot be opened ({e}): the configuration files were left as they are",
            db.display()
        )
    })?;
    let res = patronus_config::settings::import_all(
        &store,
        &etc.join("patronus.toml"),
        &etc.join("web-auth.toml"),
    )
    .await;
    store.close().await;
    res.map_err(|e| {
        anyhow::anyhow!("importing the old settings failed ({e}): the configuration files were left as they are")
    })
}

pub async fn run(o: Opts<'_>) -> anyhow::Result<()> {
    let ver = version(&o);
    let now = Utc::now();
    if o.status {
        let v = files::status(o.root, &ver);
        if o.json {
            println!("{}", serde_json::to_string_pretty(&v)?);
        } else {
            println!("{}", v["summary"].as_str().unwrap_or(""));
            for f in v["files"].as_array().into_iter().flatten() {
                match serde_json::from_value::<Outcome>(f["outcome"].clone()) {
                    Ok(out) => print(&out, o.quiet, false),
                    Err(_) => println!("{}: no merge recorded", f["file"].as_str().unwrap_or("")),
                }
                if f["cfg_pending"] == true {
                    println!("  a ._cfg file is waiting: run `patronus-cli config merge`");
                }
            }
        }
        return Ok(());
    }
    if o.snapshot_base {
        for (f, r) in files::snapshot_bases(o.root, &ver) {
            match r {
                Ok(true) if !o.quiet => {
                    println!("{f}: recorded the installed default as the merge base")
                }
                Ok(_) => {}
                Err(e) => eprintln!("{f}: {e}"),
            }
        }
        return Ok(());
    }
    // The settings the new version keeps in the database are copied out of the old files first: the merge comments
    // out a key the new shipped file no longer has (a changed [web] listen_addr, say), and that value must not be lost.
    // No database yet (a fresh install) = nothing to import. A database that cannot be opened or written = the files
    // are left exactly as they are.
    if !o.dry_run && !o.revert {
        import_first(o.root).await?;
    }
    let mut failed = false;
    let results: Vec<(
        String,
        Result<Outcome, patronus_config::config_merge::MergeError>,
    )> = if o.revert {
        files::revert(o.root, &ver, None, now)
    } else {
        files::run_all(
            o.root,
            &ver,
            if o.dry_run { Mode::DryRun } else { Mode::Apply },
            now,
        )
    };
    if o.revert && results.is_empty() {
        println!("nothing to revert: the last merge changed no file");
    }
    let mut json = Vec::new();
    for (name, r) in results {
        match r {
            Ok(out) => {
                if out.status == Status::Rejected {
                    failed = true;
                }
                if o.json {
                    json.push(serde_json::to_value(&out)?);
                } else if !(o.quiet
                    && matches!(
                        out.status,
                        Status::UpToDate | Status::Skipped | Status::Unchanged
                    ))
                {
                    print(&out, o.quiet, o.dry_run);
                }
            }
            Err(e) => {
                failed = true;
                eprintln!("{name}: {e}");
            }
        }
    }
    if o.json {
        println!("{}", serde_json::to_string_pretty(&json)?);
    }
    if failed {
        anyhow::bail!("config merge: a file was left unchanged (see above)");
    }
    Ok(())
}
