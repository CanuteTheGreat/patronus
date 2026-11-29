//! WireGuard automatic peering
//!
//! Automatically establishes WireGuard VPN tunnels between discovered sites.

use crate::{database::Database, types::*, Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::process::Command;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use x25519_dalek::{PublicKey, StaticSecret};

/// WireGuard peering manager
pub struct PeeringManager {
    db: Arc<Database>,
    own_site_id: SiteId,
    own_private_key: [u8; 32],
    own_public_key: PublicKey,
    peers: Arc<RwLock<Vec<PeerConfig>>>,
    interface_name: String,
    listen_port: u16,
    #[allow(dead_code)]
    network_prefix: String, // e.g., "10.99.0.0/16"
}

/// WireGuard peer configuration
#[derive(Clone, Debug)]
pub struct PeerConfig {
    pub site_id: SiteId,
    pub public_key: PublicKey,
    pub endpoint: String,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

/// WireGuard interface configuration
#[derive(Debug)]
pub struct InterfaceConfig {
    pub name: String,
    pub private_key: [u8; 32],
    pub listen_port: u16,
    pub address: String,
}

impl PeeringManager {
    /// Create a new peering manager
    pub fn new(
        db: Arc<Database>,
        own_site_id: SiteId,
        interface_name: String,
        listen_port: u16,
    ) -> Self {
        // Generate WireGuard keypair. `PublicKey::from([u8; 32])` does NOT
        // derive a public key from a private scalar via the X25519 base
        // point - it just wraps the given bytes AS IF they were already a
        // public key (useful for parsing a peer-supplied public key, wrong
        // here). The public key this manager advertised was therefore
        // unrelated to the private key actually handed to the kernel (via
        // `wg set ... private-key`), which DOES derive+clamp correctly -
        // confirmed live in CI: `wg show <iface> private-key` differed
        // from the advertised PUBKEY by exactly the X25519 clamped bits
        // (byte 0 and byte 31), with every other byte identical, proving
        // this was returning the raw scalar, not a derived point. Peers
        // configured with that wrong pubkey could never complete a
        // handshake with a kernel that only ever had the real, clamped
        // key pair. Fix: go through `StaticSecret`, which clamps the
        // scalar the same way `wg`'s own key derivation does, and derive
        // the public key via scalar multiplication with the base point;
        // store the CLAMPED bytes as `own_private_key` so what we hand to
        // the kernel is byte-for-byte what `own_public_key` was derived
        // from.
        use rand::RngCore;
        let mut private_key_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut private_key_bytes);
        let secret = StaticSecret::from(private_key_bytes);
        let public_key = PublicKey::from(&secret);
        // x25519-dalek 3 keeps the raw scalar in `StaticSecret` (2.x clamped
        // on construction), so clamp explicitly to keep the stored/kernel
        // private key identical to what 2.x produced.
        let private_key = clamp_scalar(secret.to_bytes());

        Self {
            db,
            own_site_id,
            own_private_key: private_key,
            own_public_key: public_key,
            peers: Arc::new(RwLock::new(Vec::new())),
            interface_name,
            listen_port,
            network_prefix: "10.99.0.0/16".to_string(),
        }
    }

    /// Get public key for announcements
    pub fn public_key(&self) -> &PublicKey {
        &self.own_public_key
    }

    /// Get this manager's own site ID, so callers can hand it to a peer
    /// out-of-band (e.g. over the same side-channel used to exchange public
    /// keys) - needed because `generate_peer_allowed_ips`/`generate_site_ip`
    /// derive the tunnel /32 deterministically FROM the site ID, so a peer
    /// can only compute the correct `allowed-ips` for us if it knows our
    /// real site ID, not a value it invented itself.
    pub fn own_site_id(&self) -> SiteId {
        self.own_site_id
    }

    /// Initialize WireGuard interface
    pub async fn initialize_interface(&self) -> Result<()> {
        info!(
            interface = %self.interface_name,
            port = self.listen_port,
            "Initializing WireGuard interface"
        );

        // Assign IP address based on site ID
        let ip_addr = self.generate_site_ip();

        // Create WireGuard interface
        self.create_interface(&ip_addr).await?;

        // Configure interface
        self.configure_interface().await?;

        // Bring interface up
        self.bring_interface_up().await?;

        info!(
            interface = %self.interface_name,
            address = %ip_addr,
            "WireGuard interface initialized"
        );

        Ok(())
    }

    /// Generate IP address for this site
    fn generate_site_ip(&self) -> String {
        // Use last 4 bytes of site ID UUID for IP
        let uuid_bytes = self.own_site_id.as_uuid().as_bytes();
        let octets = &uuid_bytes[12..16];

        format!("10.99.{}.{}/16", octets[0], octets[1])
    }

    /// Create WireGuard interface
    async fn create_interface(&self, address: &str) -> Result<()> {
        debug!("Creating WireGuard interface {}", self.interface_name);

        // ip link add dev wg-sdwan type wireguard
        let output = Command::new("ip")
            .args([
                "link",
                "add",
                "dev",
                &self.interface_name,
                "type",
                "wireguard",
            ])
            .output()
            .map_err(|e| Error::Network(format!("Failed to create interface: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Ignore if interface already exists
            if !stderr.contains("File exists") {
                return Err(Error::Network(format!(
                    "Failed to create interface: {}",
                    stderr
                )));
            }
        }

        // ip addr add {address} dev wg-sdwan
        let output = Command::new("ip")
            .args(["addr", "add", address, "dev", &self.interface_name])
            .output()
            .map_err(|e| Error::Network(format!("Failed to add address: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            // Ignore if address already exists
            if !stderr.contains("File exists") {
                return Err(Error::Network(format!("Failed to add address: {}", stderr)));
            }
        }

        Ok(())
    }

    /// Configure WireGuard interface (private key, port)
    async fn configure_interface(&self) -> Result<()> {
        debug!("Configuring WireGuard interface");

        // Convert private key to base64
        let private_key_b64 = STANDARD.encode(self.own_private_key);

        // wg set wg-sdwan private-key <(echo {private_key})
        let mut output = Command::new("wg")
            .args([
                "set",
                &self.interface_name,
                "listen-port",
                &self.listen_port.to_string(),
                "private-key",
                "/dev/stdin",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| Error::Network(format!("Failed to spawn wg command: {}", e)))?;

        // Write private key to stdin
        use std::io::Write;
        if let Some(ref mut stdin) = output.stdin {
            stdin
                .write_all(private_key_b64.as_bytes())
                .map_err(|e| Error::Network(format!("Failed to write private key: {}", e)))?;
        }

        let result = output
            .wait_with_output()
            .map_err(|e| Error::Network(format!("Failed to wait for wg command: {}", e)))?;

        if !result.status.success() {
            let stderr = String::from_utf8_lossy(&result.stderr);
            return Err(Error::Network(format!(
                "Failed to configure interface: {}",
                stderr
            )));
        }

        Ok(())
    }

    /// Bring interface up
    async fn bring_interface_up(&self) -> Result<()> {
        debug!("Bringing up WireGuard interface");

        // ip link set wg-sdwan up
        let output = Command::new("ip")
            .args(["link", "set", &self.interface_name, "up"])
            .output()
            .map_err(|e| Error::Network(format!("Failed to bring interface up: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(Error::Network(format!(
                "Failed to bring interface up: {}",
                stderr
            )));
        }

        Ok(())
    }

    /// Add peer to WireGuard interface
    pub async fn add_peer(&self, site: &Site) -> Result<()> {
        info!(
            site_id = %site.id,
            site_name = %site.name,
            "Adding WireGuard peer"
        );

        // Extract WireGuard public key from site announcement
        if site.public_key.len() != 32 {
            return Err(Error::InvalidConfig(format!(
                "Invalid public key length: {}",
                site.public_key.len()
            )));
        }

        let mut public_key_bytes = [0u8; 32];
        public_key_bytes.copy_from_slice(&site.public_key[..32]);
        let public_key = PublicKey::from(public_key_bytes);

        // Generate allowed IPs for this peer
        let allowed_ips = self.generate_peer_allowed_ips(&site.id);

        // Get endpoint from site
        let endpoint = site
            .endpoints
            .first()
            .ok_or_else(|| Error::Network("No endpoints available for site".to_string()))?
            .address
            .to_string();

        // Create peer config
        let peer_config = PeerConfig {
            site_id: site.id,
            public_key,
            endpoint: endpoint.clone(),
            allowed_ips: allowed_ips.clone(),
            persistent_keepalive: Some(25),
        };

        // Add to WireGuard
        self.add_wg_peer(&peer_config).await?;

        // Store in memory
        let mut peers = self.peers.write().await;
        peers.push(peer_config);

        // Persist both sides of the path to the sites table first: sdwan_paths
        // has FOREIGN KEY(src_site_id/dst_site_id) REFERENCES sdwan_sites(site_id),
        // and neither our own site nor the peer's site is ever upserted anywhere
        // else in this manager, so inserting the path directly always failed
        // with "FOREIGN KEY constraint failed" (confirmed live in CI - the
        // interface and WireGuard-level peer config both come up fine, it's
        // purely this bookkeeping insert that never had its prerequisite rows).
        self.db.upsert_site(site).await?;
        let own_site = Site {
            id: self.own_site_id,
            name: format!("self-{}", self.interface_name),
            public_key: self.own_public_key.as_bytes().to_vec(),
            endpoints: vec![],
            created_at: std::time::SystemTime::now(),
            last_seen: std::time::SystemTime::now(),
            status: SiteStatus::Active,
        };
        self.db.upsert_site(&own_site).await?;

        // Store path in database
        let path = Path {
            id: PathId::new(0), // Will be assigned by database
            src_site: self.own_site_id,
            dst_site: site.id,
            src_endpoint: format!("0.0.0.0:{}", self.listen_port).parse().unwrap(),
            dst_endpoint: endpoint.parse().unwrap(),
            wg_interface: Some(self.interface_name.clone()),
            metrics: PathMetrics::default(),
            status: PathStatus::Up,
        };

        let path_id = self.db.insert_path(&path).await?;

        info!(
            site_id = %site.id,
            path_id = %path_id,
            "WireGuard peer added successfully"
        );

        Ok(())
    }

    /// Generate allowed IPs for a peer
    fn generate_peer_allowed_ips(&self, site_id: &SiteId) -> Vec<String> {
        // Assign /32 based on site ID
        let uuid_bytes = site_id.as_uuid().as_bytes();
        let octets = &uuid_bytes[12..16];

        vec![format!("10.99.{}.{}/32", octets[0], octets[1])]
    }

    /// Add peer using wg command
    async fn add_wg_peer(&self, peer: &PeerConfig) -> Result<()> {
        debug!(
            site_id = %peer.site_id,
            endpoint = %peer.endpoint,
            "Configuring WireGuard peer"
        );

        let public_key_b64 = STANDARD.encode(peer.public_key.as_bytes());

        // Build wg command
        let mut args = vec![
            "set".to_string(),
            self.interface_name.clone(),
            "peer".to_string(),
            public_key_b64,
            "endpoint".to_string(),
            peer.endpoint.clone(),
            "allowed-ips".to_string(),
            peer.allowed_ips.join(","),
        ];

        if let Some(keepalive) = peer.persistent_keepalive {
            args.push("persistent-keepalive".to_string());
            args.push(keepalive.to_string());
        }

        let output = Command::new("wg")
            .args(&args)
            .output()
            .map_err(|e| Error::Network(format!("Failed to execute wg command: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(Error::Network(format!("Failed to add peer: {}", stderr)));
        }

        Ok(())
    }

    /// Remove peer from WireGuard interface
    pub async fn remove_peer(&self, site_id: &SiteId) -> Result<()> {
        info!(site_id = %site_id, "Removing WireGuard peer");

        // Find peer config
        let mut peers = self.peers.write().await;
        let peer_idx = peers
            .iter()
            .position(|p| &p.site_id == site_id)
            .ok_or_else(|| Error::SiteNotFound(site_id.to_string()))?;

        let peer = peers.remove(peer_idx);

        // Remove from WireGuard
        let public_key_b64 = STANDARD.encode(peer.public_key.as_bytes());

        let output = Command::new("wg")
            .args([
                "set",
                &self.interface_name,
                "peer",
                &public_key_b64,
                "remove",
            ])
            .output()
            .map_err(|e| Error::Network(format!("Failed to remove peer: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            warn!("Failed to remove peer from WireGuard: {}", stderr);
        }

        Ok(())
    }

    /// Get current peer count
    pub async fn peer_count(&self) -> usize {
        self.peers.read().await.len()
    }

    /// List all peers
    pub async fn list_peers(&self) -> Vec<PeerConfig> {
        self.peers.read().await.clone()
    }
}

/// RFC 7748 X25519 scalar clamping (what `wg genkey` stores and x25519-dalek
/// 2.x applied in `StaticSecret::from`).
pub(crate) fn clamp_scalar(mut k: [u8; 32]) -> [u8; 32] {
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_ip_generation() {
        let site_id = SiteId::generate();
        let db = Arc::new(Database::new(":memory:").await.unwrap());
        let manager = PeeringManager::new(db, site_id, "wg-test".to_string(), 51820);

        let ip = manager.generate_site_ip();
        assert!(ip.starts_with("10.99."));
        assert!(ip.ends_with("/16"));
    }

    #[tokio::test]
    async fn test_allowed_ips_generation() {
        let site_id = SiteId::generate();
        let db = Arc::new(Database::new(":memory:").await.unwrap());
        let manager = PeeringManager::new(db, SiteId::generate(), "wg-test".to_string(), 51820);

        let allowed_ips = manager.generate_peer_allowed_ips(&site_id);
        assert_eq!(allowed_ips.len(), 1);
        assert!(allowed_ips[0].starts_with("10.99."));
        assert!(allowed_ips[0].ends_with("/32"));
    }

    /// Fixture produced by x25519-dalek 2.x (RFC 7748 section 6.1, Alice):
    /// the key pair, and the WireGuard base64 form of both keys, must stay
    /// byte-identical after the 3.x upgrade. Also pins the clamping of a raw
    /// (unclamped) scalar, which is what `wg genkey` stores.
    #[test]
    fn x25519_fixture_from_dalek2_stays_byte_compatible() {
        use base64::Engine;
        let sk: [u8; 32] = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let pk: [u8; 32] = [
            0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
            0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
            0xaa, 0x9b, 0x4e, 0x6a,
        ];
        let secret = StaticSecret::from(sk);
        assert_eq!(PublicKey::from(&secret).to_bytes(), pk);
        let b64 = base64::engine::general_purpose::STANDARD;
        assert_eq!(
            b64.encode(pk),
            "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
        );
        assert_eq!(
            b64.encode(clamp_scalar(secret.to_bytes())),
            "cAdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LGo="
        );
        // 2.x stored the clamped scalar (RFC secret: byte 0 &= 248, byte 31 =
        // (b & 127) | 64); the public key must be the same for raw and clamped.
        assert_eq!(clamp_scalar(secret.to_bytes())[0], 0x70);
        assert_eq!(clamp_scalar(secret.to_bytes())[31], 0x6a);
        let raw = [0xffu8; 32];
        let clamped = clamp_scalar(raw);
        assert_eq!(clamped[0], 0xf8);
        assert_eq!(clamped[31], 0x7f);
        // Public key from the raw and the clamped scalar must be identical.
        assert_eq!(
            PublicKey::from(&StaticSecret::from(raw)).to_bytes(),
            PublicKey::from(&StaticSecret::from(clamped)).to_bytes()
        );
        assert_eq!(&clamped[1..31], &[0xffu8; 30][..]);
    }
}
