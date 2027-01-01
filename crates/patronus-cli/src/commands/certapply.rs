//! What `patronus cert use-set` and `patronus cert acme issue|renew` do to the running system: the
//! same steps as the certificate page (`patronus_network::cert_apply`), with the process-specific
//! parts done from here: subsystems re-applied through the change step, the web listener
//! left to look again within 10 seconds (this is not the web service).

use crate::areas::cert::AcmeIssue;
use async_trait::async_trait;
use patronus_config::{Applier, ConfigStore, DryGuard};
use patronus_network::cert_apply::{AcmeHooks, Targets};
use patronus_network::{acme, lan_ops::LanOps};
use std::sync::Arc;

pub struct CliTargets {
    store: Arc<ConfigStore>,
    ops: LanOps,
    firewall: Arc<dyn Applier>,
}

pub async fn targets(store: &Arc<ConfigStore>) -> anyhow::Result<CliTargets> {
    let firewall: Arc<dyn Applier> =
        Arc::new(DryGuard(Arc::new(patronus_firewall::FirewallApplier)));
    Ok(CliTargets {
        store: store.clone(),
        ops: LanOps::new(store.clone(), "cli").with_firewall(firewall.clone()),
        firewall,
    })
}

#[async_trait]
impl Targets for CliTargets {
    async fn reapply(&self, name: &str) -> anyhow::Result<()> {
        self.ops.reapply(name).await.map(|_| ())
    }

    async fn reload_ipsec(&self) -> anyhow::Result<()> {
        let Some(a) = patronus_network::vpn_appliers()
            .into_iter()
            .find(|a| a.name() == "ipsec")
        else {
            anyhow::bail!("IPsec is not built into this binary");
        };
        let a = patronus_network::applyd::RemoteApplier::wrap(a);
        patronus_network::vpn::change(
            &self.store,
            a.as_ref(),
            self.firewall.as_ref(),
            "cli",
            "use a managed certificate",
            |_s| async { Ok(()) },
        )
        .await
    }

    async fn save_web_tls(&self, cert: &str, key: &str) -> anyhow::Result<()> {
        patronus_config::webui::change(
            &self.store,
            "cli",
            Some(self.firewall.as_ref()),
            &patronus_config::webui::WebInput {
                tls_cert: Some(cert.to_string()),
                tls_key: Some(key.to_string()),
                ..Default::default()
            },
        )
        .await
    }
}

/// `cert acme issue` and `cert acme renew`.
pub async fn acme_order(a: AcmeIssue, store: &Arc<ConfigStore>) -> anyhow::Result<()> {
    let t = Arc::new(targets(store).await?);
    let env = acme::AcmeEnv::system(
        store,
        Arc::new(AcmeHooks {
            store: store.clone(),
            targets: t,
        }),
    )
    .await?;
    match a {
        AcmeIssue::Issue {
            name,
            domains,
            challenge,
            provider,
            key_type,
            no_auto_renew,
        } => {
            let c = acme::issue(
                store,
                &env,
                acme::AcmeRequest {
                    name,
                    domains,
                    challenge,
                    provider,
                    key_type,
                    auto_renew: !no_auto_renew,
                },
            )
            .await?;
            println!(
                "issued {} for {} ({} days left)",
                c.name,
                c.sans.join(", "),
                c.days_left
            );
        }
        AcmeIssue::Renew { name } => {
            let c = acme::renew(store, &env, &name).await?;
            println!("renewed {} ({} days left)", c.name, c.days_left);
        }
    }
    Ok(())
}
