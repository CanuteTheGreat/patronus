//! `patronus policy`: removed, see `removed.rs`.

use crate::areas::policy::PolicyCommands;
use std::path::PathBuf;

pub async fn handle_policy_command(
    _action: PolicyCommands,
    _config_path: PathBuf,
) -> anyhow::Result<()> {
    super::removed::removed(
        "policy",
        "Routing and firewall policy is on the web page (Firewall, Routing); `patronus firewall apply` loads the stored rules.",
    )
}
