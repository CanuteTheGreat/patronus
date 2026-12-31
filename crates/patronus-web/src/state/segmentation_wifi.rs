//! Per-device Wi-Fi credentials (USE=wifi-ap), web side. The work (networks, devices with their own
//! passphrase, rotation, revocation, audited reveal, live stations) is `patronus_network::seg_ops`, shared
//! with `patronus segmentation wifi ...`; this adds what only a page needs: the QR picture.
//!
//! Passphrases are returned once when a device is created or rotated, or by an
//! explicit admin reveal that writes an audit row; no listing ever carries one.

use super::LanManager;
use patronus_config::seg::DeviceInput;
use patronus_config::seg_wifi::{self, SECRET_SHOWN_ONCE};
use serde_json::{json, Value};

fn issued_json(i: &seg_wifi::Issued) -> Value {
    json!({
        "device": i.device,
        "credential_id": i.credential_id,
        "network": i.network,
        "ssid": i.ssid,
        "security": i.security,
        "secret": i.secret,
        "qr": i.qr,
        "qr_svg": crate::qrcode::generate_qr_code_svg(&i.qr).ok(),
        "note": SECRET_SHOWN_ONCE,
    })
}

impl LanManager {
    /// A device with its own passphrase; the secret is in the answer, once.
    pub async fn wifi_device_create(&self, i: DeviceInput, network: &str) -> anyhow::Result<Value> {
        Ok(issued_json(&self.wifi_device_issue(i, network).await?))
    }

    pub async fn wifi_rotate(&self, device_id: i64, grace_secs: i64) -> anyhow::Result<Value> {
        Ok(issued_json(
            &self.wifi_rotate_issue(device_id, grace_secs).await?,
        ))
    }

    /// Reveal a stored passphrase (the caller is an administrator); audited.
    pub async fn wifi_reveal(&self, cred_id: i64, user: &str) -> anyhow::Result<Value> {
        let (secret, ssid, security) = self.wifi_reveal_secret(cred_id, user).await?;
        let qr = seg_wifi::wifi_uri(&ssid, &secret, &security);
        Ok(json!({
            "secret": secret, "ssid": ssid, "qr": qr,
            "qr_svg": crate::qrcode::generate_qr_code_svg(&qr).ok(),
        }))
    }
}
