//! A single connection per displayed code. Neither router sends the code.
//! SPAKE2 authenticates the two roles. Each encrypted record has a distinct
//! nonce (direction and sequence) under this connection's ephemeral key.
use anyhow::{anyhow, ensure, Result};
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
use rand::Rng;
use serde_json::Value;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub fn new_code() -> String {
    format!("{:08}", rand::rngs::OsRng.gen_range(0u32..100_000_000))
}

pub struct Channel<T> {
    io: T,
    cipher: ChaCha20Poly1305,
    tx: u64,
    rx: u64,
}

impl<T: AsyncRead + AsyncWrite + Unpin> Channel<T> {
    pub async fn open(mut io: T, code: &str, owner: bool) -> Result<Self> {
        ensure!(
            code.len() == 8 && code.bytes().all(|b| b.is_ascii_digit()),
            "Enter the eight digits on the standby."
        );
        let password = Password::new(code.as_bytes());
        let a = Identity::new(b"Patronus HA pairing v1 owner");
        let b = Identity::new(b"Patronus HA pairing v1 standby");
        let (exchange, outbound) = if owner {
            Spake2::<Ed25519Group>::start_a(&password, &a, &b)
        } else {
            Spake2::<Ed25519Group>::start_b(&password, &a, &b)
        };
        io.write_all(&outbound).await?;
        let mut inbound = vec![0; outbound.len()];
        io.read_exact(&mut inbound).await?;
        let key = exchange
            .finish(&inbound)
            .map_err(|_| anyhow!("Invalid pairing exchange"))?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(&key).map_err(|_| anyhow!("Invalid pairing key"))?;
        let mut channel = Self {
            io,
            cipher,
            tx: owner as u64,
            rx: (!owner) as u64,
        };
        // Confirm both ends have the key before either issues a credential.
        channel.send(&Value::Bool(true)).await?;
        ensure!(
            channel.receive().await? == true,
            "Pairing confirmation failed"
        );
        Ok(channel)
    }

    fn nonce(seq: &mut u64) -> Result<Nonce> {
        let mut nonce = Nonce::default();
        nonce[4..].copy_from_slice(&seq.to_be_bytes());
        *seq = seq
            .checked_add(2)
            .ok_or_else(|| anyhow!("Pairing session exhausted"))?;
        Ok(nonce)
    }

    pub async fn send(&mut self, value: &Value) -> Result<()> {
        let data = serde_json::to_vec(value)?;
        let encrypted = self
            .cipher
            .encrypt(&Self::nonce(&mut self.tx)?, data.as_slice())
            .map_err(|_| anyhow!("Cannot seal pairing message"))?;
        self.io.write_u16(encrypted.len().try_into()?).await?;
        self.io.write_all(&encrypted).await?;
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<Value> {
        let size = self.io.read_u16().await?;
        let mut encrypted = vec![0; usize::from(size)];
        self.io.read_exact(&mut encrypted).await?;
        let data = self
            .cipher
            .decrypt(&Self::nonce(&mut self.rx)?, encrypted.as_slice())
            .map_err(|_| anyhow!("Pairing failed. Request a new code and try again."))?;
        Ok(serde_json::from_slice(&data)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn both_routers_confirm_the_code_before_credentials_are_exchanged() {
        let (a, b) = tokio::io::duplex(1024);
        let (owner, standby) = tokio::join!(
            Channel::open(a, "01234567", true),
            Channel::open(b, "01234567", false)
        );
        let (mut owner, mut standby) = (owner.unwrap(), standby.unwrap());
        for n in 0..3 {
            owner.send(&json!({"step":n})).await.unwrap();
            assert_eq!(standby.receive().await.unwrap(), json!({"step":n}));
            standby.send(&json!("ack")).await.unwrap();
            assert_eq!(owner.receive().await.unwrap(), "ack");
        }
    }

    #[tokio::test]
    async fn mismatched_codes_never_open_a_channel() {
        let (a, b) = tokio::io::duplex(1024);
        let code = new_code();
        let other = format!("{:08}", (code.parse::<u32>().unwrap() + 1) % 100_000_000);
        let (a, b) = tokio::join!(
            Channel::open(a, &code, true),
            Channel::open(b, &other, false)
        );
        assert!(a.is_err() && b.is_err());
    }
}
