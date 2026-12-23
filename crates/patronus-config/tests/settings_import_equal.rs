//! Before/after proof: the effective web and update settings are identical before the upgrade (old layered
//! resolve: built-in < env < patronus.toml < store) and after it (file values imported once, then ignored);
//! a later edit of the file changes nothing; the database wins; a store with its own value keeps it.
//! One test function: it sets PATRONUS_BOOTSTRAP (process-wide).

use patronus_config::store::ConfigStore;
use patronus_config::{updates, webui};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SAMPLE: &str = include_str!("../../../gentoo/net-firewall/patronus/files/patronus.toml");

const CASES: &[&str] = &[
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
        assert_eq!(format!("{before_w:?}"), format!("{after_w:?}"), "web case {i}");
        assert_eq!(format!("{before_u:?}"), format!("{after_u:?}"), "update case {i}");
        // the file changes afterwards: the database wins, nothing moves
        std::fs::write(&file, "[web]\nhttps_port = 7777\n[update]\nchannel = \"development\"\n").unwrap();
        let again_w = webui::resolve(Some(&store)).await;
        let again_u = updates::resolve(Some(&store)).await;
        assert_eq!(format!("{after_w:?}"), format!("{again_w:?}"), "web case {i} after a file edit");
        assert_eq!(format!("{after_u:?}"), format!("{again_u:?}"), "update case {i} after a file edit");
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
