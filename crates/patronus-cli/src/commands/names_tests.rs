//! The commands for names, time and traffic against a store without daemons: each one runs the real
//! `exec` of the command and then reads the store back (the effect), plus the failure paths.

use super::{ddns, dns, ntp, qos};
use crate::areas::ddns::{DdnsCommands, Secret};
use crate::areas::dns::*;
use crate::areas::ntp::NtpCommands;
use crate::areas::qos::QosCommands;
use async_trait::async_trait;
use patronus_config::{Applier, ApplyReport, ConfigStore, Phase};
use patronus_network::lan_ops::LanOps;
use patronus_network::{ddns as nddns, dns as ndns, dnsfilter, ntp as nntp, shaping};
use std::sync::Arc;

async fn ops() -> LanOps {
    LanOps::with_appliers(
        Arc::new(ConfigStore::open_in_memory().await.unwrap()),
        vec![],
        "cli",
    )
}

/// A daemon that refuses its configuration.
struct Refuses(&'static str);
#[async_trait]
impl Applier for Refuses {
    fn name(&self) -> &'static str {
        self.0
    }
    fn phase(&self) -> Phase {
        Phase::Services
    }
    async fn apply(&self, _s: &ConfigStore) -> patronus_core::Result<ApplyReport> {
        Err(patronus_core::Error::Config(
            "Invalid generated config".into(),
        ))
    }
    async fn render(&self, _s: &ConfigStore) -> patronus_core::Result<String> {
        Ok(String::new())
    }
}

fn set_args() -> SetArgs {
    SetArgs {
        mode: None,
        upstreams: None,
        dnssec: None,
        upstream_tls: None,
        upstream_tls_name: None,
        interfaces: None,
        local_domain: None,
        cache_size: None,
        log_queries: None,
        block_mode: None,
        blocklist_urls: None,
        rebind_protection: None,
        rebind_exceptions: None,
    }
}

#[tokio::test]
async fn dns_set_changes_the_store_and_says_what_changed() {
    let o = ops().await;
    let a = SetArgs {
        mode: Some("forwarder".into()),
        cache_size: Some(500),
        ..set_args()
    };
    let t = dns::exec(&o, DnsCommands::Set(a)).await.unwrap();
    assert!(
        t.contains("mode auto -> forwarder") && t.contains("cache size 10000 -> 500"),
        "{t}"
    );
    let s = ndns::settings(o.store()).await.unwrap();
    assert_eq!((s.mode.as_str(), s.cache_size), ("forwarder", 500));
    let again = SetArgs {
        mode: Some("forwarder".into()),
        ..set_args()
    };
    let t = dns::exec(&o, DnsCommands::Set(again)).await.unwrap();
    assert!(t.contains("already like that"), "{t}");
}

#[tokio::test]
async fn dns_set_bad_value_changes_nothing_and_a_refusing_daemon_undoes_it() {
    let o = ops().await;
    let bad = SetArgs {
        block_mode: Some("refused".into()),
        ..set_args()
    };
    let e = dns::exec(&o, DnsCommands::Set(bad))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("nxdomain"), "{e}");
    let o2 = LanOps::with_appliers(o.store.clone(), vec![Arc::new(Refuses("dns"))], "cli");
    let a = SetArgs {
        cache_size: Some(77),
        ..set_args()
    };
    assert!(dns::exec(&o2, DnsCommands::Set(a)).await.is_err());
    assert_eq!(
        ndns::settings(o.store()).await.unwrap().cache_size,
        ndns::DEFAULT_CACHE_SIZE
    );
}

#[tokio::test]
async fn dns_hosts_domains_and_blocks_are_added_and_deleted() {
    let o = ops().await;
    dns::exec(
        &o,
        DnsCommands::Host {
            action: HostCommands::Add {
                hostname: "nas".into(),
                domain: "home.lan".into(),
                address: "192.168.1.20".into(),
                description: None,
            },
        },
    )
    .await
    .unwrap();
    let h = ndns::list_hosts(o.store()).await.unwrap();
    assert_eq!(h.len(), 1);
    dns::exec(
        &o,
        DnsCommands::Domain {
            action: DomainCommands::Add {
                domain: "corp.example".into(),
                server: "10.0.0.53@5353".into(),
                description: None,
            },
        },
    )
    .await
    .unwrap();
    assert_eq!(ndns::list_domains(o.store()).await.unwrap()[0].port, 5353);
    dns::exec(
        &o,
        DnsCommands::Block {
            action: BlockCommands::Add {
                domain: "ads.example".into(),
                description: None,
            },
        },
    )
    .await
    .unwrap();
    assert_eq!(ndns::list_blocked(o.store()).await.unwrap().len(), 1);
    let shown = dns::exec(
        &o,
        DnsCommands::Show {
            output: "text".into(),
        },
    )
    .await
    .unwrap();
    assert!(
        shown.contains("nas.home.lan -> 192.168.1.20") && shown.contains("ads.example"),
        "{shown}"
    );
    let j = dns::exec(
        &o,
        DnsCommands::Show {
            output: "json".into(),
        },
    )
    .await
    .unwrap();
    assert!(j.contains("\"hosts\"") && j.contains("\"blocklist\""));
    let id = h[0].id;
    dns::exec(
        &o,
        DnsCommands::Host {
            action: HostCommands::Delete { id },
        },
    )
    .await
    .unwrap();
    assert!(ndns::list_hosts(o.store()).await.unwrap().is_empty());
    let e = dns::exec(
        &o,
        DnsCommands::Host {
            action: HostCommands::Delete { id: 99 },
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(e.contains("patronus dns show"), "{e}");
    let e = dns::exec(
        &o,
        DnsCommands::Host {
            action: HostCommands::Add {
                hostname: "x".into(),
                domain: "home.lan".into(),
                address: "not-an-ip".into(),
                description: None,
            },
        },
    )
    .await;
    assert!(e.is_err());
    assert!(ndns::list_hosts(o.store()).await.unwrap().is_empty());
}

#[tokio::test]
async fn dns_filter_allow_settings_and_log() {
    let o = ops().await;
    dns::exec(
        &o,
        DnsCommands::Filter {
            action: FilterCommands::Allow {
                action: FilterAllowCommands::Add {
                    kind: "domain".into(),
                    pattern: "example.com".into(),
                    description: None,
                },
            },
        },
    )
    .await
    .unwrap();
    let a = dnsfilter::list_allow(o.store()).await.unwrap();
    assert_eq!(a[0].pattern, "example.com");
    let t = dns::exec(
        &o,
        DnsCommands::Filter {
            action: FilterCommands::Settings {
                refresh_hours: Some(12),
                max_domains: None,
            },
        },
    )
    .await
    .unwrap();
    assert!(t.contains("refresh hours 24 -> 12"), "{t}");
    assert_eq!(
        dnsfilter::filter_settings(o.store())
            .await
            .unwrap()
            .refresh_hours,
        12
    );
    dns::exec(
        &o,
        DnsCommands::Filter {
            action: FilterCommands::Allow {
                action: FilterAllowCommands::Delete { id: a[0].id },
            },
        },
    )
    .await
    .unwrap();
    assert!(dnsfilter::list_allow(o.store()).await.unwrap().is_empty());
    let e = dns::exec(
        &o,
        DnsCommands::Filter {
            action: FilterCommands::List {
                action: FilterListCommands::Delete { id: 99 },
            },
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(e.contains("patronus dns filter show"), "{e}");
    let t = dns::exec(
        &o,
        DnsCommands::Filter {
            action: FilterCommands::Log {
                action: FilterLogCommands::Clear,
            },
        },
    )
    .await
    .unwrap();
    assert!(t.contains("already empty"), "{t}");
}

fn no_secret() -> Secret {
    Secret {
        password_file: None,
        password_stdin: false,
    }
}

#[tokio::test]
async fn ddns_add_set_delete_and_the_password_stays_private() {
    let o = ops().await;
    let dir = tempfile::tempdir().unwrap();
    let pw = dir.path().join("pw");
    std::fs::write(&pw, "s3cret-token\n").unwrap();
    ddns::exec(
        &o,
        DdnsCommands::Add {
            provider: "duckdns".into(),
            hostname: "home.duckdns.org".into(),
            interface: nddns::DEFAULT_INTERFACE.into(),
            username: None,
            server: None,
            family: nddns::DEFAULT_FAMILY.into(),
            description: None,
            disabled: false,
            secret: Secret {
                password_file: Some(pw),
                password_stdin: false,
            },
        },
    )
    .await
    .unwrap();
    let c = nddns::list(o.store()).await.unwrap();
    assert_eq!(
        (c[0].hostname.as_str(), c[0].password.as_deref()),
        ("home.duckdns.org", Some("s3cret-token"))
    );
    let j = ddns::exec(
        &o,
        DdnsCommands::List {
            output: "json".into(),
        },
    )
    .await
    .unwrap();
    assert!(
        !j.contains("s3cret-token") && j.contains("has_password"),
        "{j}"
    );
    let id = c[0].id;
    let t = ddns::exec(
        &o,
        DdnsCommands::Set {
            id,
            provider: None,
            hostname: None,
            interface: None,
            username: None,
            server: None,
            family: Some("both".into()),
            description: None,
            enabled: Some(false),
            secret: no_secret(),
        },
    )
    .await
    .unwrap();
    assert!(
        t.contains("enabled true -> false") && t.contains("family ipv4 -> both"),
        "{t}"
    );
    let c = nddns::get(o.store(), id).await.unwrap().unwrap();
    assert!(!c.enabled && c.family == "both" && c.password.as_deref() == Some("s3cret-token"));
    let e = ddns::exec(
        &o,
        DdnsCommands::Set {
            id: 99,
            provider: None,
            hostname: None,
            interface: None,
            username: None,
            server: None,
            family: None,
            description: None,
            enabled: Some(false),
            secret: no_secret(),
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(e.contains("patronus ddns list"), "{e}");
    let e = ddns::exec(
        &o,
        DdnsCommands::Add {
            provider: "duckdns".into(),
            hostname: "x.example".into(),
            interface: "@wan".into(),
            username: None,
            server: None,
            family: "ipv4".into(),
            description: None,
            disabled: false,
            secret: no_secret(),
        },
    )
    .await;
    assert!(e.is_err(), "duckdns needs its token");
    ddns::exec(&o, DdnsCommands::Delete { id }).await.unwrap();
    assert!(nddns::list(o.store()).await.unwrap().is_empty());
    assert!(ddns::exec(&o, DdnsCommands::Delete { id }).await.is_err());
}

#[tokio::test]
async fn ntp_set_changes_the_store_and_rejects_a_bad_mode() {
    let o = ops().await;
    let set = |servers: Option<&str>, access: Option<&str>| NtpCommands::Set {
        enabled: Some(true),
        servers: servers.map(Into::into),
        interfaces: None,
        access_mode: access.map(Into::into),
        allow: None,
        deny: None,
        ratelimit: None,
        gps_enabled: None,
        gps_device: None,
        gps_baud: None,
        gps_pps_device: None,
        gps_offset: None,
        gps_prefer: None,
    };
    let t = ntp::exec(&o, set(Some("0.pool.ntp.org,1.pool.ntp.org"), None))
        .await
        .unwrap();
    assert!(
        t.contains("enabled false -> true")
            && t.contains("servers pool.ntp.org -> 0.pool.ntp.org,1.pool.ntp.org"),
        "{t}"
    );
    let s = nntp::settings(o.store()).await.unwrap();
    assert!(s.enabled && s.servers.len() == 2);
    let t = ntp::exec(&o, set(Some("0.pool.ntp.org,1.pool.ntp.org"), None))
        .await
        .unwrap();
    assert!(t.contains("already like that"), "{t}");
    let e = ntp::exec(&o, set(None, Some("everyone")))
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("interfaces or explicit"), "{e}");
    let j = ntp::exec(
        &o,
        NtpCommands::Show {
            output: "json".into(),
        },
    )
    .await
    .unwrap();
    assert!(j.contains("\"settings\""));
}

#[tokio::test]
async fn qos_add_set_delete() {
    let o = ops().await;
    qos::exec(
        &o,
        QosCommands::Add {
            interface: "@wan".into(),
            mode: "cake".into(),
            rate_kbit: Some(90000),
            disabled: false,
            description: None,
        },
    )
    .await
    .unwrap();
    let l = shaping::list(o.store()).await.unwrap();
    assert_eq!((l[0].mode.as_str(), l[0].rate_kbit), ("cake", Some(90000)));
    let id = l[0].id;
    let t = qos::exec(
        &o,
        QosCommands::Set {
            id,
            interface: None,
            mode: None,
            rate_kbit: Some(50000),
            enabled: None,
            description: None,
        },
    )
    .await
    .unwrap();
    assert!(t.contains("rate kbit 90000 -> 50000"), "{t}");
    assert_eq!(
        shaping::list(o.store()).await.unwrap()[0].rate_kbit,
        Some(50000)
    );
    let e = qos::exec(
        &o,
        QosCommands::Add {
            interface: "@lan".into(),
            mode: "cake".into(),
            rate_kbit: Some(10),
            disabled: false,
            description: None,
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(e.contains("rate"), "{e}");
    let e = qos::exec(
        &o,
        QosCommands::Set {
            id: 99,
            interface: None,
            mode: None,
            rate_kbit: Some(100),
            enabled: None,
            description: None,
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(e.contains("patronus qos list"), "{e}");
    qos::exec(&o, QosCommands::Delete { id }).await.unwrap();
    assert!(shaping::list(o.store()).await.unwrap().is_empty());
    assert!(qos::exec(&o, QosCommands::Delete { id })
        .await
        .unwrap_err()
        .to_string()
        .contains("patronus qos list"));
}

#[cfg(feature = "certs")]
mod certs {
    use crate::areas::cert::{
        AcmeCommands, AcmeSettingsCommands, CertCommands, CsrCommands, SignArgs,
    };
    use patronus_network::{acme, certmgr};

    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn have_openssl() -> bool {
        std::process::Command::new("openssl")
            .arg("version")
            .output()
            .is_ok()
    }

    async fn run(db: &std::path::Path, c: CertCommands) -> anyhow::Result<()> {
        crate::commands::cert::run(c, Some(db.to_path_buf())).await
    }

    #[tokio::test]
    async fn cert_settings_and_acme_settings_change_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("store.db");
        run(
            &db,
            CertCommands::Settings {
                warn_days: Some(21),
                crl_base_url: Some("https://r.example.com/".into()),
            },
        )
        .await
        .unwrap();
        let store = crate::commands::apply::open_store(Some(&db)).await.unwrap();
        assert_eq!(certmgr::warn_days(&store).await, 21);
        assert_eq!(certmgr::crl_base(&store).await, "https://r.example.com");
        assert!(run(
            &db,
            CertCommands::Settings {
                warn_days: Some(0),
                crl_base_url: None
            }
        )
        .await
        .is_err());
        assert!(run(
            &db,
            CertCommands::Settings {
                warn_days: None,
                crl_base_url: Some("ftp://x".into())
            }
        )
        .await
        .is_err());
        assert_eq!(certmgr::warn_days(&store).await, 21);
        run(
            &db,
            CertCommands::Acme {
                action: AcmeCommands::Settings {
                    action: AcmeSettingsCommands::Set {
                        directory: None,
                        email: Some("admin@example.com".into()),
                        ca_file: None,
                        renew_days: Some(20),
                        dns_wait_secs: None,
                        dns_check_server: None,
                        eab_kid: None,
                        eab_hmac_file: None,
                    },
                },
            },
        )
        .await
        .unwrap();
        let s = acme::settings(&store).await.unwrap();
        assert_eq!((s.email.as_str(), s.renew_days), ("admin@example.com", 20));
        let bad = run(
            &db,
            CertCommands::Acme {
                action: AcmeCommands::Settings {
                    action: AcmeSettingsCommands::Set {
                        directory: None,
                        email: Some("not an address".into()),
                        ca_file: None,
                        renew_days: None,
                        dns_wait_secs: None,
                        dns_check_server: None,
                        eab_kid: None,
                        eab_hmac_file: None,
                    },
                },
            },
        )
        .await;
        assert!(bad.is_err());
        assert_eq!(
            acme::settings(&store).await.unwrap().email,
            "admin@example.com"
        );
    }

    #[tokio::test]
    async fn csr_create_sign_complete_with_an_own_authority() {
        if !have_openssl() {
            eprintln!("SKIP: no openssl");
            return;
        }
        let _g = LOCK.lock().await;
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("PATRONUS_PKI_DIR", dir.path().join("pki"));
        let db = dir.path().join("store.db");
        run(
            &db,
            CertCommands::CaCreate {
                name: "home".into(),
                kind: "root".into(),
                parent: None,
                key_type: None,
                days: Some(30),
            },
        )
        .await
        .unwrap();
        run(
            &db,
            CertCommands::Csr {
                action: CsrCommands::Create {
                    name: "web".into(),
                    cn: Some("router.lan".into()),
                    san: vec!["router.lan".into()],
                    usage: "server".into(),
                    key_type: None,
                    org: None,
                },
            },
        )
        .await
        .unwrap();
        let store = crate::commands::apply::open_store(Some(&db)).await.unwrap();
        assert!(certmgr::csr_pem(&store, "web")
            .await
            .unwrap()
            .contains("CERTIFICATE REQUEST"));
        let sign = |name: &str| SignArgs {
            ca: "home".into(),
            name: Some(name.into()),
            usage: "server".into(),
            days: Some(10),
            san: vec![],
        };
        run(
            &db,
            CertCommands::Csr {
                action: CsrCommands::Sign {
                    id: "web".into(),
                    args: sign("web-cert"),
                },
            },
        )
        .await
        .unwrap();
        let certs = certmgr::list_certs(&store).await.unwrap();
        assert!(certs
            .iter()
            .any(|c| c.name == "web-cert" && c.ca_name.as_deref() == Some("home")));
        // an unknown authority or request fails and adds nothing
        let n = certs.len();
        assert!(run(
            &db,
            CertCommands::Csr {
                action: CsrCommands::Sign {
                    id: "web".into(),
                    args: SignArgs {
                        ca: "nope".into(),
                        ..sign("x")
                    }
                }
            }
        )
        .await
        .is_err());
        assert!(run(
            &db,
            CertCommands::Csr {
                action: CsrCommands::Pem { id: "nope".into() }
            }
        )
        .await
        .is_err());
        assert_eq!(certmgr::list_certs(&store).await.unwrap().len(), n);
        std::env::remove_var("PATRONUS_PKI_DIR");
    }
}
