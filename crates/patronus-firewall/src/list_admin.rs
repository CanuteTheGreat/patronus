//! Lists and switches of the Firewall page that the command line shares with it: aliases, schedules,
//! interface groups and the management-network-only switch. One change step (snapshot, store,
//! load into the kernel, undo when the load fails, audit) for the page and for `patronus firewall ...`.

use crate::aliases::{self, Alias};
use crate::rule_admin::RuleAdmin;
use crate::schedule::{self, Schedule};
use serde::{Deserialize, Serialize};

fn store_err(e: patronus_core::Error) -> anyhow::Error {
    anyhow::anyhow!("{e}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasBody {
    /// Required on create (the path names it on update).
    #[serde(default)]
    pub name: Option<String>,
    /// `host` or `port`.
    #[serde(rename = "type", alias = "alias_type")]
    pub alias_type: String,
    /// Entries; each string may hold several separated by commas,
    /// spaces or newlines.
    #[serde(default)]
    pub entries: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// URL table / GeoIP / threat-feed source (type `geoip`, `urltable`
    /// and `urltable_ports` fill it from `entries` when omitted).
    #[serde(default)]
    pub source: Option<aliases::AliasSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleBody {
    /// `mon`..`sun` (each string may hold a comma list).
    #[serde(default)]
    pub days: Vec<String>,
    /// HH:MM
    pub start: String,
    /// HH:MM (end <= start wraps past midnight)
    pub end: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// What an alias can hold (the page's "What it holds" list and `--type` of `firewall alias add`).
pub const ALIAS_TYPES: &[&str] = &["host", "port", "urltable", "urltable_ports", "geoip"];

/// The days of a schedule, in week order.
pub const SCHEDULE_DAYS: &[&str] = &["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

impl RuleAdmin<'_> {
    /// Every alias as stored.
    pub async fn list_alias_objects(&self) -> anyhow::Result<Vec<Alias>> {
        aliases::load_aliases(self.store).await.map_err(store_err)
    }

    /// Every schedule as stored.
    pub async fn list_schedule_objects(&self) -> anyhow::Result<Vec<Schedule>> {
        schedule::load_schedules(self.store)
            .await
            .map_err(store_err)
    }

    pub async fn mgmt_only(&self) -> bool {
        patronus_config::defaults::mgmt_only(self.store).await
    }

    pub async fn set_mgmt_only(&self, on: bool) -> anyhow::Result<()> {
        use patronus_config::defaults::MGMT_ONLY_KEY;
        let old = self.mgmt_only().await;
        let txt = |b: bool| if b { "true" } else { "false" };
        self.snapshot(format!("set management network only {}", txt(on)))
            .await?;
        self.store
            .save_system_config(MGMT_ONLY_KEY, txt(on))
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = self.store.save_system_config(MGMT_ONLY_KEY, txt(old)).await;
            return Err(e);
        }
        self.audit("update", "mgmt_only", txt(on), serde_json::Value::Null)
            .await;
        Ok(())
    }

    fn body_to_alias(name: &str, b: &AliasBody) -> anyhow::Result<Alias> {
        let entries: Vec<String> = b
            .entries
            .iter()
            .flat_map(|e| e.split([',', '\n', ' ']))
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect();
        crate::feeds::build_alias(
            name,
            &b.alias_type,
            entries,
            b.description.clone(),
            b.source.clone(),
        )
        .map_err(store_err)
    }

    pub async fn create_alias(&self, b: AliasBody) -> anyhow::Result<()> {
        let name = b.name.clone().unwrap_or_default();
        let a = Self::body_to_alias(name.trim(), &b)?;
        if aliases::get_alias(self.store, &a.name)
            .await
            .map_err(store_err)?
            .is_some()
        {
            anyhow::bail!("Invalid request: alias {} already exists", a.name);
        }
        self.snapshot(format!("create alias {}", a.name)).await?;
        aliases::save_alias(self.store, &a)
            .await
            .map_err(store_err)?;
        // the new sets must exist before a rule can reference them
        if let Err(e) = self.push().await {
            let _ = aliases::delete_alias(self.store, &a.name).await;
            return Err(e);
        }
        self.audit(
            "create",
            "alias",
            &a.name,
            serde_json::to_value(&a).unwrap_or_default(),
        )
        .await;
        Ok(())
    }

    /// Change an alias. Only the nft set elements are swapped (one
    /// transaction, no ruleset reload); a type change needs a full apply.
    /// Returns true if the update was applied live (sets only).
    pub async fn update_alias(&self, name: &str, b: AliasBody) -> anyhow::Result<bool> {
        let mut a = Self::body_to_alias(name, &b)?;
        let Some(old) = aliases::get_alias(self.store, name)
            .await
            .map_err(store_err)?
        else {
            anyhow::bail!("Alias {name} not found");
        };
        // a self-filling alias keeps what it fetched until the next refresh
        if a.source.is_some() {
            a.entries = old.entries.clone();
        }
        if old.kind != a.kind
            && !aliases::alias_users(self.store, name)
                .await
                .map_err(store_err)?
                .is_empty()
        {
            anyhow::bail!("Invalid request: alias {name} is in use; its type cannot change");
        }
        self.snapshot(format!("update alias {name}")).await?;
        aliases::save_alias(self.store, &a)
            .await
            .map_err(store_err)?;
        // the stored alias also carries what its names resolved to
        let a = aliases::get_alias(self.store, name)
            .await
            .map_err(store_err)?
            .unwrap_or(a);
        let live = if old.kind == a.kind {
            let script = aliases::update_sets_script(&a).map_err(store_err)?;
            match crate::nftables::execute_nft_script(&script) {
                Ok(_) => true,
                Err(e) => {
                    tracing::warn!("live alias update failed ({e}); re-applying the ruleset");
                    false
                }
            }
        } else {
            false
        };
        if !live {
            if let Err(e) = self.push().await {
                let _ = aliases::save_alias(self.store, &old).await;
                return Err(e);
            }
        }
        self.audit(
            "update",
            "alias",
            name,
            serde_json::to_value(&a).unwrap_or_default(),
        )
        .await;
        Ok(live)
    }

    pub async fn delete_alias(&self, name: &str) -> anyhow::Result<()> {
        let Some(old) = aliases::get_alias(self.store, name)
            .await
            .map_err(store_err)?
        else {
            anyhow::bail!("Alias {name} not found");
        };
        self.snapshot(format!("delete alias {name}")).await?;
        aliases::delete_alias(self.store, name)
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = aliases::save_alias(self.store, &old).await;
            return Err(e);
        }
        self.audit("delete", "alias", name, serde_json::Value::Null)
            .await;
        Ok(())
    }

    fn body_to_schedule(name: &str, b: &ScheduleBody) -> anyhow::Result<Schedule> {
        Schedule {
            name: name.to_string(),
            days: b
                .days
                .iter()
                .flat_map(|d| d.split([',', ' ']))
                .filter(|d| !d.is_empty())
                .map(str::to_string)
                .collect(),
            start: b.start.clone(),
            end: b.end.clone(),
            description: b.description.clone().filter(|d| !d.trim().is_empty()),
        }
        .validated()
        .map_err(store_err)
    }

    /// Create (`create = true`) or replace a schedule, then re-apply (a
    /// changed window can switch rules on or off).
    pub async fn save_schedule(
        &self,
        name: &str,
        b: ScheduleBody,
        create: bool,
    ) -> anyhow::Result<()> {
        let s = Self::body_to_schedule(name.trim(), &b)?;
        let all = schedule::load_schedules(self.store)
            .await
            .map_err(store_err)?;
        let old = all.iter().find(|x| x.name == s.name).cloned();
        match (&old, create) {
            (Some(_), true) => anyhow::bail!("Invalid request: schedule {} already exists", s.name),
            (None, false) => anyhow::bail!("Schedule {} not found", s.name),
            _ => {}
        }
        self.snapshot(format!("save schedule {}", s.name)).await?;
        schedule::save_schedule(self.store, &s)
            .await
            .map_err(store_err)?;
        if let Err(e) = self.push().await {
            match &old {
                Some(o) => {
                    let _ = schedule::save_schedule(self.store, o).await;
                }
                None => {
                    let _ = schedule::delete_schedule(self.store, &s.name).await;
                }
            }
            return Err(e);
        }
        self.audit(
            "save",
            "schedule",
            &s.name,
            serde_json::to_value(&s).unwrap_or_default(),
        )
        .await;
        Ok(())
    }

    pub async fn delete_schedule(&self, name: &str) -> anyhow::Result<()> {
        if !schedule::load_schedules(self.store)
            .await
            .map_err(store_err)?
            .iter()
            .any(|s| s.name == name)
        {
            anyhow::bail!("Schedule {name} not found");
        }
        self.snapshot(format!("delete schedule {name}")).await?;
        schedule::delete_schedule(self.store, name)
            .await
            .map_err(store_err)?;
        self.audit("delete", "schedule", name, serde_json::Value::Null)
            .await;
        Ok(())
    }

    fn group_err(e: patronus_core::Error) -> anyhow::Error {
        match e {
            patronus_core::Error::Config(m) => anyhow::anyhow!("{m}"),
            e => anyhow::anyhow!("{e}"),
        }
    }

    /// Every group with the devices its members resolve to now and the rules that use it.
    pub async fn list_groups(&self) -> anyhow::Result<Vec<serde_json::Value>> {
        use crate::ifgroups as g;
        let groups = g::load(self.store).await.map_err(store_err)?;
        let mut roles = g::Roles::new();
        for (name, role) in self.store.interface_roles().await.map_err(store_err)? {
            roles.entry(role).or_default().push(name);
        }
        let mut out = Vec::new();
        for x in &groups {
            out.push(serde_json::json!({
                "name": x.name,
                "description": x.description,
                "members": x.members,
                "token": format!("{}{}", g::GROUP_PREFIX, x.name),
                "devices": g::group_devices(&groups, &x.name, &roles),
                "used_by": g::users(self.store, &x.name).await.map_err(store_err)?,
            }));
        }
        Ok(out)
    }

    /// Create (`create`) or replace a group, then re-apply the firewall (a membership change
    /// changes the set the rules match); undone when the apply fails.
    pub async fn save_group(
        &self,
        name: &str,
        description: Option<String>,
        members: Vec<String>,
        create: bool,
    ) -> anyhow::Result<()> {
        use crate::ifgroups as g;
        let grp = g::validate(&g::InterfaceGroup {
            name: name.to_string(),
            description,
            members,
        })
        .map_err(Self::group_err)?;
        let old = g::get(self.store, &grp.name).await.map_err(store_err)?;
        match (&old, create) {
            (Some(_), true) => anyhow::bail!(
                "Invalid request: interface group {} already exists",
                grp.name
            ),
            (None, false) => anyhow::bail!("Interface group {} not found", grp.name),
            _ => {}
        }
        self.snapshot(format!("save interface group {}", grp.name))
            .await?;
        g::save(self.store, &grp).await.map_err(store_err)?;
        if let Err(e) = self.push().await {
            match &old {
                Some(o) => {
                    let _ = g::save(self.store, o).await;
                }
                None => {
                    let _ = g::delete(self.store, &grp.name).await;
                }
            }
            return Err(e);
        }
        self.audit(
            if create { "create" } else { "update" },
            "interface_group",
            &grp.name,
            serde_json::to_value(&grp).unwrap_or_default(),
        )
        .await;
        Ok(())
    }

    /// Delete a group; refused while a rule uses it.
    pub async fn delete_group(&self, name: &str) -> anyhow::Result<()> {
        use crate::ifgroups as g;
        let Some(old) = g::get(self.store, name).await.map_err(store_err)? else {
            anyhow::bail!("Interface group {name} not found");
        };
        let users = g::users(self.store, name).await.map_err(store_err)?;
        if !users.is_empty() {
            anyhow::bail!(
                "Invalid request: interface group {name} is used by {}; remove it from those first",
                users.join(", ")
            );
        }
        self.snapshot(format!("delete interface group {name}"))
            .await?;
        g::delete(self.store, name).await.map_err(store_err)?;
        if let Err(e) = self.push().await {
            let _ = g::save(self.store, &old).await;
            return Err(e);
        }
        self.audit("delete", "interface_group", name, serde_json::Value::Null)
            .await;
        Ok(())
    }
}
