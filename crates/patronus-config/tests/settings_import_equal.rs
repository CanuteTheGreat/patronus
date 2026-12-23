//! Before/after proof: the effective web and update settings are identical before the upgrade (old layered
//! resolve: built-in < env < patronus.toml < store) and after it (file values imported once, then ignored);
//! a later edit of the file changes nothing; the database wins; a store with its own value keeps it.
//! One test function: it sets PATRONUS_BOOTSTRAP (process-wide).

use patronus_config::store::ConfigStore;
use patronus_config::{settings, updates, webui};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SAMPLE: &str = include_str!("../../../gentoo/net-firewall/patronus/files/patronus.toml");

const SHIPPED_BEFORE: &str = include_str!("fixtures/patronus-shipped-before.toml");

const CASES: &[&str] = &[
    // the file every installed router has (CONFIG_PROTECT keeps it through the upgrade)
    SHIPPED_BEFORE,
    // the shipped sample (only comments + listen_addr in [web])
    SAMPLE,
    // everything set
    "[web]\nlisten_addr = \"10.1.1.1\"\nhttps_port = 8444\nhttp_redirect_port = 0\nextra_https_ports = [9443, 9444]\ntls_cert = \"/etc/c.pem\"\ntls_key = \"/etc/k.pem\"\n[update]\nchannel = \"testing\"\noverlay_uri = \"https://example.invalid/o.git\"\nbinhost_uri = \"\"\nrepo_location = \"/srv/ov\"\n",
    // explicit empty extra list = none; listen as a list
    "[web]\nlisten = [\"10.0.0.1\", \"fd00::1\"]\nextra_https_ports = []\n",
    // junk values are ignored by the old code too
    "[web]\nhttps_port = 0\n[update]\nchannel = \"nightly\"\n",
    // no file content at all
    "",
];

#[tokio::test]
async fn effective_settings_are_equal_before_and_after_the_import() {
    let _g = LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("patronus.toml");
    std::env::set_var("PATRONUS_BOOTSTRAP", &file);
    std::env::remove_var("PATRONUS_LAST_GOOD");
    for (i, text) in CASES.iter().enumerate() {
        std::fs::write(&file, text).unwrap();
        let store = ConfigStore::open_in_memory().await.unwrap();
        // BEFORE: the old resolve, spelled out
        let before_w = webui::WebSettings::default()
            .overlay(&webui::Layer::from_env())
            .overlay(&webui::Layer::from_toml(text))
            .overlay(&webui::Layer::from_store(&store).await);
        let before_u = updates::UpdateSettings::default().overlay(&updates::Layer::from_toml(text));
        // AFTER: the new resolve (imports on first use)
        let after_w = webui::resolve(Some(&store)).await;
        let after_u = updates::resolve(Some(&store)).await;
        assert_eq!(
            format!("{before_w:?}"),
            format!("{after_w:?}"),
            "web case {i}"
        );
        assert_eq!(
            format!("{before_u:?}"),
            format!("{after_u:?}"),
            "update case {i}"
        );
        // the file changes afterwards: the database wins, nothing moves
        std::fs::write(
            &file,
            "[web]\nhttps_port = 7777\n[update]\nchannel = \"development\"\n",
        )
        .unwrap();
        let again_w = webui::resolve(Some(&store)).await;
        let again_u = updates::resolve(Some(&store)).await;
        assert_eq!(
            format!("{after_w:?}"),
            format!("{again_w:?}"),
            "web case {i} after a file edit"
        );
        assert_eq!(
            format!("{after_u:?}"),
            format!("{again_u:?}"),
            "update case {i} after a file edit"
        );
    }
}

#[tokio::test]
async fn a_database_value_beats_the_file_and_the_file_is_the_way_back_when_there_is_no_database() {
    let _g = LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("patronus.toml");
    std::env::set_var("PATRONUS_BOOTSTRAP", &file);
    std::env::set_var("PATRONUS_LAST_GOOD", dir.path().join("none.json"));
    std::fs::write(&file, "[web]\nhttps_port = 9000\n").unwrap();
    let snap = dir.path().join("none.json");
    // no database, no snapshot yet: the file is the way back in
    assert_eq!(webui::resolve(None).await.https_port, 9000);
    let store = ConfigStore::open_in_memory().await.unwrap();
    store.set_setting("web.https_port", "8444").await.unwrap();
    // the database wins over the file (and takes the last-good snapshot)
    assert_eq!(webui::resolve(Some(&store)).await.https_port, 8444);
    assert!(snap.exists());
    // database gone: the last good value, not the older file value
    assert_eq!(webui::resolve(None).await.https_port, 8444);
    // damaged snapshot: back to the file
    std::fs::write(&snap, "{ torn").unwrap();
    assert_eq!(webui::resolve(None).await.https_port, 9000);
    // nothing at all: the safe built-in default
    std::fs::remove_file(&file).unwrap();
    assert_eq!(webui::resolve(None).await.https_port, 443);
}

/// The package update: import from the OLD files first, then the config merge rewrites them (a key the new shipped
/// file no longer has is commented out). The effective settings after both equal the ones before.
#[tokio::test]
async fn import_then_merge_loses_nothing() {
    use patronus_config::config_merge::Mode;
    use patronus_config::config_merge_files as files;
    let _g = LOCK.lock().await;
    let root = tempfile::tempdir().unwrap();
    let etc = root.path().join("etc/patronus");
    let def = root.path().join("usr/share/patronus/defaults");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&def).unwrap();
    // the box: the previous shipped file, edited by the admin
    let live = SHIPPED_BEFORE
        .replace("listen_addr = \"0.0.0.0\"", "listen_addr = \"10.1.1.1\"")
        .replace("# https_port = 443", "https_port = 8444")
        .replace("# extra_https_ports = [8443]", "extra_https_ports = [9443]")
        .replace("# channel = \"stable\"", "channel = \"testing\"");
    std::fs::write(etc.join("patronus.toml"), &live).unwrap();
    std::fs::write(
        etc.join("web-auth.toml"),
        "admin_groups = [\"netops\", \"wheel\"]\nallow_root = true\n",
    )
    .unwrap();
    std::fs::write(def.join("patronus.toml"), SAMPLE).unwrap();
    std::fs::write(
        def.join("web-auth.toml"),
        include_str!("../../../gentoo/net-firewall/patronus/files/web-auth.toml"),
    )
    .unwrap();
    std::env::set_var("PATRONUS_BOOTSTRAP", etc.join("patronus.toml"));
    std::env::remove_var("PATRONUS_LAST_GOOD");
    std::env::remove_var("PATRONUS_WEB_UI");

    // BEFORE (old code, old files)
    let before_w = webui::WebSettings::default()
        .overlay(&webui::Layer::from_env())
        .overlay(&webui::Layer::from_toml(&live));
    let before_u = updates::UpdateSettings::default().overlay(&updates::Layer::from_toml(&live));

    // the update: import first, then merge
    let store = ConfigStore::open_in_memory().await.unwrap();
    settings::import_all(
        &store,
        &etc.join("patronus.toml"),
        &etc.join("web-auth.toml"),
    )
    .await
    .unwrap();
    let out = files::run_all(root.path(), "9", Mode::Apply, chrono::Utc::now());
    for (n, r) in &out {
        assert!(r.is_ok(), "{n}: {r:?}");
    }
    let merged = std::fs::read_to_string(etc.join("patronus.toml")).unwrap();
    assert!(
        merged.contains("# listen_addr = \"10.1.1.1\""),
        "the merge commented the key out, as designed:\n{merged}"
    );

    // AFTER (new code, merged files): equal
    let after_w = webui::resolve(Some(&store)).await;
    let after_u = updates::resolve(Some(&store)).await;
    assert_eq!(format!("{before_w:?}"), format!("{after_w:?}"));
    assert_eq!(format!("{before_u:?}"), format!("{after_u:?}"));
    assert_eq!(after_w.listen, vec!["10.1.1.1".to_string()]);
    let auth = settings::auth_effective(Some(&store), "web-auth.toml", None).await;
    assert_eq!(auth.admin_groups, vec!["netops", "wheel"]);
    assert!(auth.allow_root);
}
