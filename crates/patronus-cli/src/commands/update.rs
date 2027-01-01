//! `patronus update`: the update channel and mirror from the console or a
//! script, plus the same check/apply jobs as System > Updates (run as root).
//!
//! * `patronus update channel` shows the effective settings;
//!   `--set stable|testing|development`, `--mirror URI` (empty = default),
//!   `--binhost URI|none` store them in the config store (`update.*`) and write
//!   Portage's configuration (`patronus_network::update_channel`).
//! * `patronus update check [--no-sync]` / `patronus update apply [--scope patronus|world]`
//!   start the background job; `patronus update status` prints it.

use super::apply::open_store;
use patronus_config::updates::{self, UpdateInput};
use serde_json::{json, Value};
use std::path::Path;

fn print_settings(s: &updates::UpdateSettings) {
    println!(
        "channel:  {} ({})",
        s.channel.as_str(),
        s.channel.describe()
    );
    println!("mirror:   {} (sync-type {})", s.overlay_uri, s.sync_type());
    println!(
        "binhost:  {}",
        if s.binhost_uri.is_empty() {
            "none (built from source)"
        } else {
            &s.binhost_uri
        }
    );
    println!("overlay:  {}", s.repo_location);
}

pub async fn channel(
    db: Option<&Path>,
    set: Option<String>,
    mirror: Option<String>,
    binhost: Option<String>,
) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let change = set.is_some() || mirror.is_some() || binhost.is_some();
    if change {
        // the channel is the track now (development = daily)
        let track_before = (
            store
                .load_system_config(up::K_TRACK)
                .await?
                .unwrap_or_default(),
            store
                .load_system_config(updates::K_CHANNEL)
                .await?
                .unwrap_or_default(),
        );
        if let Some(c) = &set {
            let t = Track::parse(c).ok_or_else(|| {
                anyhow::anyhow!(
                    "Invalid update settings: unknown channel '{c}' (stable, testing or daily)"
                )
            })?;
            if up::load(&store).await.track != t {
                // a person picked a track: never the installer's default again
                store.save_system_config(up::K_ORIGIN, "user").await?;
            }
            store.save_system_config(up::K_TRACK, t.as_str()).await?;
            store.save_system_config(updates::K_CHANNEL, "").await?;
        }
        let before = updates::save(
            &store,
            &UpdateInput {
                channel: None,
                overlay_uri: mirror,
                binhost_uri: binhost,
                ..Default::default()
            },
        )
        .await?;
        let eff = update_view::portage_settings(&store, false).await;
        if patronus_network::sysops::has_portage() {
            if let Err(e) = patronus_network::update_channel::apply(
                &eff,
                &patronus_network::update_channel::PortagePaths::default(),
            ) {
                updates::restore(&store, &before).await?;
                store
                    .save_system_config(up::K_TRACK, &track_before.0)
                    .await?;
                store
                    .save_system_config(updates::K_CHANNEL, &track_before.1)
                    .await?;
                anyhow::bail!("writing Portage's configuration failed, nothing changed: {e}");
            }
        }
        let _ = store
            .audit(
                "console",
                "update",
                "update-channel",
                None,
                &json!({"channel": eff.channel.as_str(), "overlay_uri": eff.overlay_uri}),
            )
            .await;
    }
    print_settings(&update_view::portage_settings(&store, false).await);
    Ok(())
}

/// `patronus update configure`: (re)write Portage's configuration for the effective update settings WITHOUT changing them. Run by the
/// package's pkg_postinst (every install and upgrade, image build included), so any installed system, whichever image it came from,
/// has the overlay in repos.conf and can `emerge --sync` + `emerge -avuUND @world`. Works with no config store yet (defaults + patronus.toml).
pub async fn configure(db: Option<&Path>) -> anyhow::Result<()> {
    let path = db
        .map(std::path::PathBuf::from)
        .unwrap_or_else(patronus_config::store::default_db_path);
    let eff = if path.exists() {
        let store = open_store(db).await?;
        // settle who chose the settings (an update brings the setting, not a new behaviour: nothing chosen is changed)
        if let Some(line) = up::heal(&store).await {
            println!("{line}");
        }
        update_view::portage_settings(&store, false).await
    } else {
        updates::resolve(None).await
    };
    if !patronus_network::sysops::has_portage() {
        println!("no Portage on this system: nothing to configure");
        return Ok(());
    }
    let r = patronus_network::update_channel::apply(
        &eff,
        &patronus_network::update_channel::PortagePaths::default(),
    )
    .map_err(|e| anyhow::anyhow!("writing Portage's configuration failed: {e}"))?;
    println!("channel {}: {}", eff.channel.as_str(), r);
    // say in one line what this machine follows, when that is not what is set (see `patronus update status`)
    if path.exists() {
        let store = open_store(db).await?;
        if let Some(n) = view(&store).await["track_note"].as_str() {
            println!("{n}");
        }
    }
    Ok(())
}

fn print_job(v: &Value) {
    let j = v.get("job").unwrap_or(v);
    println!(
        "job: {} {} {}{}",
        j["kind"].as_str().unwrap_or("-"),
        j["scope"].as_str().unwrap_or(""),
        j["state"].as_str().unwrap_or("none"),
        j["exit_code"]
            .as_i64()
            .map(|c| format!(" (exit {c})"))
            .unwrap_or_default()
    );
    if let Some(t) = j["log_tail"].as_str() {
        if !t.is_empty() {
            println!("{t}");
        }
    }
}

/// `check` / `apply` with the configured channel (same as the web UI).
pub async fn job(db: Option<&Path>, action: &str, sync: bool, scope: &str) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    // a press of Check or Apply: manual, so the update policy's masks are lifted for this run
    let chan = patronus_network::update_view::portage_settings(&store, true).await;
    let v = patronus_network::sysops::handle(
        action,
        &json!({"sync": sync, "scope": scope, "channel_settings": chan}),
    )?;
    print_job(&v);
    // the policy masks are lifted for this run: wait for it to end, then put them back
    // (`patronus update configure` does the same later if this is interrupted)
    println!("waiting for it to finish (Ctrl-C leaves it running; `patronus update configure` restores the policy masks)");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(5));
        let st = patronus_network::sysops::handle("update_status", &Value::Null)?;
        if st["job"]["state"] != "running" {
            print_job(&st);
            break;
        }
    }
    if patronus_network::sysops::has_portage() {
        let s = update_view::portage_settings(&store, false).await;
        patronus_network::update_channel::apply(
            &s,
            &patronus_network::update_channel::PortagePaths::default(),
        )?;
    }
    Ok(())
}

pub fn status() -> anyhow::Result<()> {
    let v = patronus_network::sysops::handle("update_status", &Value::Null)?;
    let lc = &v["last_check"];
    if let Some(p) = lc["pending"].as_array() {
        println!("last check: {} package(s) pending", p.len());
        for x in p {
            println!(
                "  {} {} -> {}",
                x["atom"].as_str().unwrap_or(""),
                x["from"].as_str().unwrap_or("new"),
                x["version"].as_str().unwrap_or("")
            );
        }
    } else {
        println!("last check: none");
    }
    print_job(&v);
    Ok(())
}

// ------------------------------------------------------------------ track and policy (the SPEC)

use patronus_config::update_policy::{self as up, Policy, Track};
use patronus_network::update_view;

/// The page's view of the settings, for the console.
async fn view(store: &patronus_config::ConfigStore) -> Value {
    let cfg = up::load(store).await;
    let status = up::load_status(store).await;
    let repo = updates::resolve(Some(store)).await.repo_location;
    let m = update_view::machine();
    let (index, err) = match update_view::load_index(&m.tier, Path::new(&repo)) {
        Ok(i) => (i, None),
        Err(e) => (None, Some(e)),
    };
    use chrono::Timelike;
    let n = chrono::Local::now();
    let mut v = update_view::view(
        &cfg,
        &status,
        update_view::installed().as_ref(),
        index.as_ref(),
        err.as_deref(),
        &m,
        n.hour() * 60 + n.minute(),
        &n.format("%Y-%m-%d").to_string(),
    );
    v["packages"] = update_view::packages_view(&m);
    v
}

fn when(epoch: i64) -> String {
    if epoch <= 0 {
        return "never".into();
    }
    chrono::DateTime::<chrono::Utc>::from_timestamp(epoch, 0)
        .map(|d| {
            d.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        })
        .unwrap_or_default()
}

fn print_settings_view(v: &Value) {
    let s = &v["settings"];
    let track = s["track"].as_str().unwrap_or("");
    let pol = s["policy"].as_str().unwrap_or("");
    println!(
        "Track:    {} ({})",
        Track::parse(track).map(|t| t.label()).unwrap_or(track),
        Track::parse(track).map(|t| t.describe()).unwrap_or("")
    );
    if let Some(n) = v["track_note"].as_str() {
        println!(
            "Following: {} - {n}",
            Track::parse(v["effective_track"].as_str().unwrap_or(""))
                .map(|t| t.label())
                .unwrap_or("")
        );
    }
    println!(
        "Updates:  {} ({}){}",
        Policy::parse(pol).map(|p| p.label()).unwrap_or(pol),
        Policy::parse(pol).map(|p| p.describe()).unwrap_or(""),
        if s["chosen"] == true {
            ""
        } else {
            "  [never chosen: this system stays manual until you choose]"
        }
    );
    if let Some(w) = v["none_warning"].as_str() {
        println!("          {w}");
    }
    let win = &v["window"];
    if v["embedded"] == true {
        println!(
            "Restart in the window: {}",
            if s["restart_in_window"] == true {
                "allowed"
            } else {
                "not allowed (updates are shown, not installed)"
            }
        );
    }
    println!(
        "Window:   {} to {}{}",
        win["start"].as_str().unwrap_or(""),
        win["end"].as_str().unwrap_or(""),
        win["device_start"]
            .as_str()
            .map(|d| format!(" (your device starts at {d})"))
            .unwrap_or_default()
    );
    // per-package updates of the small routers: the words come from `patronus-pkg table`, the page shows the same text
    let p = &v["packages"];
    if p["available"] == true {
        if let Some(t) = p["text"].as_str().filter(|t| !t.is_empty()) {
            println!("\nPackages:");
            for l in t.lines() {
                println!("  {l}");
            }
        }
    } else if let Some(n) = p["note"].as_str() {
        println!("\nPackages: {n}");
    }
}

pub async fn settings(db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    print_settings_view(&view(&store).await);
    Ok(())
}

pub async fn tracks(db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let v = view(&store).await;
    if v["checked"] != true {
        println!("Not checked yet: run `patronus update check` (or wait for the updater) first.");
    }
    for t in v["tracks"].as_array().into_iter().flatten() {
        let sel = t["track"] == v["settings"]["track"];
        if t["available"] == true {
            println!(
                "{} {:<8} {} ({})  {}",
                if sel { "*" } else { " " },
                t["label"].as_str().unwrap_or(""),
                t["version"].as_str().unwrap_or(""),
                t["date"].as_str().unwrap_or(""),
                t["describe"].as_str().unwrap_or("")
            );
            if let Some(n) = t["behind_note"].as_str() {
                println!("             {n}");
            }
        } else {
            println!(
                "{} {:<8} not offered: {}",
                if sel { "*" } else { " " },
                t["label"].as_str().unwrap_or(""),
                t["unavailable_note"].as_str().unwrap_or("")
            );
        }
    }
    Ok(())
}

pub async fn set(
    db: Option<&Path>,
    track: Option<String>,
    policy: Option<String>,
    window: Option<String>,
    restart: Option<String>,
) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let (ws, we) = match window.as_deref() {
        None => (None, None),
        Some(w) => {
            let (a, b) = w.split_once('-').ok_or_else(|| {
                anyhow::anyhow!("Invalid window '{w}': use HH:MM-HH:MM, for example 03:00-05:00")
            })?;
            (Some(a.trim().to_string()), Some(b.trim().to_string()))
        }
    };
    let restart_in_window = match restart.as_deref() {
        None => None,
        Some("yes" | "on" | "true") => Some(true),
        Some("no" | "off" | "false") => Some(false),
        Some(o) => anyhow::bail!("Invalid --restart-in-window '{o}': yes or no"),
    };
    if track.is_none() && policy.is_none() && ws.is_none() && restart_in_window.is_none() {
        anyhow::bail!("nothing to set: give --track, --updates, --window or --restart-in-window");
    }
    let input = up::ConfigInput {
        track,
        policy,
        window_start: ws,
        window_end: we,
        restart_in_window,
        ..Default::default()
    };
    let before = update_view::change_settings(&store, input).await?;
    if patronus_network::sysops::has_portage() {
        let s = update_view::portage_settings(&store, false).await;
        if let Err(e) = patronus_network::update_channel::apply(
            &s,
            &patronus_network::update_channel::PortagePaths::default(),
        ) {
            up::restore(&store, &before).await?;
            anyhow::bail!("writing Portage's configuration failed, nothing changed: {e}");
        }
    }
    let now = up::load(&store).await;
    let _ = store
        .audit(
            "console",
            "update",
            "update-settings",
            None,
            &json!({"track": now.track.as_str(), "policy": now.policy.as_str(),
                    "window": format!("{}-{}", now.window_start, now.window_end),
                    "restart_in_window": now.restart_in_window}),
        )
        .await;
    print_settings_view(&view(&store).await);
    Ok(())
}

/// `patronus update status`: the settings, the installed version, what the last run did, and the job.
pub async fn full_status(db: Option<&Path>) -> anyhow::Result<()> {
    let store = open_store(db).await?;
    let v = view(&store).await;
    print_settings_view(&v);
    match v["installed_info"]["version"].as_str() {
        Some(i) => println!(
            "Installed: {i} (series {})",
            v["installed_info"]["series"].as_str().unwrap_or("")
        ),
        None => println!("Installed: unknown"),
    }
    // the newest version on each track, and why a newer one is (not) installed: never silent
    for t in v["tracks"].as_array().into_iter().flatten() {
        match t["version"].as_str() {
            Some(ver) if t["available"] == true => println!(
                "Newest {:<8} {ver} ({})",
                format!("{}:", t["label"].as_str().unwrap_or("")),
                t["date"].as_str().unwrap_or("")
            ),
            _ => println!(
                "Newest {:<8} none ({})",
                format!("{}:", t["label"].as_str().unwrap_or("")),
                t["unavailable_note"].as_str().unwrap_or("")
            ),
        }
    }
    if let Some(n) = v["why_not_installed"].as_str().filter(|n| !n.is_empty()) {
        println!("Newer:    {n}");
    }
    if let Some(i) = v["pick"]["install"].as_str() {
        println!("Will install: {i}");
    }
    if let Some(n) = v["pick"]["note"].as_str() {
        println!("          {n}");
    }
    for k in ["behind_note", "closed_note"] {
        if let Some(n) = v[k].as_str() {
            println!("          {n}");
        }
    }
    let st = &v["status"];
    println!(
        "Last check:   {}",
        when(st["last_check"].as_i64().unwrap_or(0))
    );
    println!(
        "Last result:  {}{}",
        st["last_result"].as_str().unwrap_or("none"),
        st["message"]
            .as_str()
            .filter(|m| !m.is_empty())
            .map(|m| format!(": {m}"))
            .unwrap_or_default()
    );
    for r in st["regressions"].as_array().into_iter().flatten() {
        println!(
            "              got worse: {}: {}",
            r["what"].as_str().unwrap_or(""),
            r["detail"].as_str().unwrap_or("")
        );
    }
    println!("Next run:     {}", st["next_run"].as_str().unwrap_or(""));
    println!(
        "{} needed: {}",
        if st["reboot_word"] == "restart" {
            "Restart"
        } else {
            "Reboot"
        },
        if st["reboot_needed"] == true {
            "yes"
        } else {
            "no"
        }
    );
    println!();
    status()
}
