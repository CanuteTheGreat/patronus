//! Patronus Configuration Management
//!
//! Handles configuration storage, loading, and persistence.

use serde::{Deserialize, Serialize};

pub mod accounts;
pub mod api_keys;
pub mod applier;
pub mod apply;
pub mod config_merge;
pub mod config_merge_files;
pub mod dashboard;
pub mod db;
pub mod db_busy;
pub mod db_trace;
pub mod declarative;
pub mod defaults;
pub mod gendiff;
pub mod generations;
pub mod genfile;
pub mod hasync;
pub mod hasync_v2;
pub mod logview;
pub mod mgmt;
pub mod migrate;
pub mod nic_identity;
pub mod policy;
pub mod seg;
pub mod seg_wifi;
pub mod seg_wifi_chan;
pub mod settings;
pub mod store;
pub mod update_policy;
pub mod updates;
pub mod web_users;
pub mod webui;

pub use applier::{
    Applier, ApplierOutcome, ApplierRegistry, ApplyReport, ApplyRunReport, DryGuard, Phase,
};
pub use apply::{
    ApplyEngine, ApplyResult, ChangeOp, ConfigChange, ConfigSnapshot, DiffResult, StateManager,
};
pub use declarative::{
    AddressSpec, ConfigParser, DeclarativeConfig, Direction, FirewallRuleSpec, Metadata,
    NatRuleSpec, ResourceKind, ResourceSpec, RuleAction,
};
pub use defaults::{ensure_defaults, Bootstrap};
pub use mgmt::{ensure_management, ManagementSpec};
pub use store::{ConfigStore, RuleOrigin};

/// Main system configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemConfig {
    pub hostname: String,
    pub domain: String,
    pub timezone: String,
    pub dns_servers: Vec<String>,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            hostname: "patronus".to_string(),
            domain: "local".to_string(),
            timezone: "UTC".to_string(),
            dns_servers: vec!["8.8.8.8".to_string(), "8.8.4.4".to_string()],
        }
    }
}
