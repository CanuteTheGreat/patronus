//! `patronus ipdb`: the DB-IP lite country + ASN databases behind the
//! traffic insight (and the GeoIP alias sets). `update` is what the monthly
//! job (`patronus-ipdb.timer`, or `/etc/cron.monthly/patronus-ipdb` on
//! OpenRC) runs; the web UI's feed task and `Refresh` button use the same
//! code. A database that is still fresh is left alone unless `--force`.

use super::apply::open_store;
use patronus_core::{Error, Result as CoreResult};
use patronus_firewall::{asn, feeds};
use std::path::PathBuf;
use std::sync::Mutex;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A download that stops at the first sign that the server cannot be reached. A router without a working
/// internet link would otherwise wait out the connection time limit for every file and every month (four times
/// here); once one download cannot connect, the others answer the same at once, so the command ends in seconds
/// with "cannot reach ...", and the older files stay as they are.
pub struct Reach<'a> {
    inner: &'a dyn feeds::Fetcher,
    down: Mutex<Option<String>>,
}

impl<'a> Reach<'a> {
    pub fn new(inner: &'a dyn feeds::Fetcher) -> Self {
        Self {
            inner,
            down: Mutex::new(None),
        }
    }
}

/// curl says (6) host not resolved, (7) cannot connect, (28) timed out, (35/52/56) the connection broke.
fn is_unreachable(msg: &str) -> bool {
    [
        "curl: (6)",
        "curl: (7)",
        "curl: (28)",
        "curl: (35)",
        "curl: (52)",
        "curl: (56)",
    ]
    .iter()
    .any(|c| msg.contains(c))
}

fn host_of(url: &str) -> &str {
    url.split("//")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or(url)
}

#[async_trait::async_trait]
impl feeds::Fetcher for Reach<'_> {
    async fn fetch(&self, url: &str, max_bytes: u64) -> CoreResult<Vec<u8>> {
        if let Some(why) = self.down.lock().unwrap().clone() {
            return Err(Error::Config(why));
        }
        match self.inner.fetch(url, max_bytes).await {
            Err(e) if is_unreachable(&e.to_string()) => {
                let detail = e.to_string();
                // "download failed: curl: (28) Connection timed out ..." -> "Connection timed out ..."
                let tail = detail.rsplit("curl: ").next().unwrap_or(&detail);
                let detail = tail
                    .split_once(") ")
                    .map_or(tail, |(_, m)| m)
                    .trim()
                    .to_string();
                let why = format!("cannot reach {}: {detail}", host_of(url));
                *self.down.lock().unwrap() = Some(why.clone());
                Err(Error::Config(why))
            }
            other => other,
        }
    }
}

/// Refresh both databases (when due, or `force`). Fails (exit status 1) when
/// a database could not be refreshed AND is missing; a failed refresh next to
/// an older usable file only warns, the job retries next month.
pub async fn update(db: Option<PathBuf>, force: bool) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let out =
        asn::refresh_ip_databases(&store, &Reach::new(&feeds::CurlFetcher), force, now()).await;
    let mut missing = vec![];
    for (name, r) in out {
        match r {
            Ok(true) => println!("{name}: updated"),
            Ok(false) => println!("{name}: still fresh, nothing to do (--force downloads anyway)"),
            Err(e) => {
                let present = match name.as_str() {
                    "country" => feeds::geoip_db_path().exists(),
                    _ => asn::asn_db_path().exists(),
                };
                eprintln!(
                    "{name}: refresh failed: {e}{}",
                    if present {
                        " (keeping the older file)"
                    } else {
                        ""
                    }
                );
                if !present {
                    missing.push(name);
                }
            }
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        anyhow::bail!("no usable database for: {}", missing.join(", "))
    }
}

/// Where the databases are and how old they are.
pub async fn status(db: Option<PathBuf>) -> anyhow::Result<()> {
    let store = open_store(db.as_deref()).await?;
    let g = feeds::geoip_status(&store).await?;
    let a = asn::asn_status(&store).await?;
    println!(
        "country  {}  {} bytes  updated {:?}  {}",
        feeds::geoip_db_path().display(),
        g.size_bytes,
        g.updated,
        g.status
    );
    println!(
        "asn      {}  {} bytes  updated {:?}  {}",
        asn::asn_db_path().display(),
        a.size_bytes,
        a.updated,
        a.status
    );
    println!("IP geolocation by DB-IP.com (CC BY 4.0)");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use feeds::Fetcher;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Dead(AtomicUsize);

    #[async_trait::async_trait]
    impl Fetcher for Dead {
        async fn fetch(&self, _url: &str, _max: u64) -> CoreResult<Vec<u8>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::Config(
                "download failed: curl: (28) Connection timed out after 10001 milliseconds".into(),
            ))
        }
    }

    #[tokio::test]
    async fn a_server_that_cannot_be_reached_is_tried_once_and_named() {
        let dead = Dead(AtomicUsize::new(0));
        let r = Reach::new(&dead);
        for url in [
            "https://download.db-ip.com/free/dbip-country-lite-2027-01.csv.gz",
            "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz",
            "https://download.db-ip.com/free/dbip-asn-lite-2027-01.csv.gz",
        ] {
            let e = r.fetch(url, 1000).await.unwrap_err().to_string();
            assert!(
                e.contains("cannot reach download.db-ip.com: Connection timed out"),
                "{e}"
            );
        }
        assert_eq!(
            dead.0.load(Ordering::SeqCst),
            1,
            "only the first download tried to connect"
        );
    }

    #[tokio::test]
    async fn other_failures_do_not_stop_the_next_download() {
        struct NotFound(AtomicUsize);
        #[async_trait::async_trait]
        impl Fetcher for NotFound {
            async fn fetch(&self, _u: &str, _m: u64) -> CoreResult<Vec<u8>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(Error::Config(
                    "download failed: curl: (22) The requested URL returned error: 404".into(),
                ))
            }
        }
        let nf = NotFound(AtomicUsize::new(0));
        let r = Reach::new(&nf);
        assert!(r.fetch("https://h/a", 1).await.is_err());
        assert!(r.fetch("https://h/b", 1).await.is_err());
        assert_eq!(
            nf.0.load(Ordering::SeqCst),
            2,
            "a missing month falls back to the month before"
        );
    }
}
