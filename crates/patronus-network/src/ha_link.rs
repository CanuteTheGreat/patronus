//! HA v2 sync-link transport (design-v2.md 2.2.B and 2.2.C): small signed records from one member to the other, used for the
//! WAN lease copy ([`KIND_WAN`]) and the DHCP lease database ([`KIND_DHCP`]).
//!
//! One TCP connection per record: `HASY1 <kind> <generation> <body length>\n`, the body, then the 32-byte HMAC-SHA256 of
//! everything before it, keyed with the pair's shared secret (`ha.gate.secret`, the same file the gate uses). The generation is the
//! sender's wall clock in milliseconds, so it grows across restarts; the receiver keeps a record only when its generation is
//! newer than the one it holds for that kind (a replayed or reordered record is dropped) and writes it atomically
//! (`<dir>/<kind>` and `<dir>/<kind>.gen`), so a reader never sees half a record. Bodies are capped ([`MAX_BODY`]).
//!
//! No async runtime: blocking sockets with timeouts, one thread per role. The records travel on the sync link only.

use hmac_sha256::hmac;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const KIND_WAN: &str = "wanlease";
pub const KIND_DHCP: &str = "dhcpleases";
/// The sync-link port of the record transport (the gate uses 7001 on the LAN path).
pub const PORT: u16 = 7003;
/// Largest body accepted (a few thousand DHCP leases fit).
pub const MAX_BODY: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub kind: String,
    pub generation: u64,
    pub body: Vec<u8>,
}

/// Pure HMAC-SHA256 (RFC 2104) on top of `sha2`, kept here so the transport has no new dependency.
mod hmac_sha256 {
    use sha2::{Digest, Sha256};

    pub fn hmac(key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&Sha256::digest(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; 64];
        let mut opad = [0x5cu8; 64];
        for i in 0..64 {
            ipad[i] ^= k[i];
            opad[i] ^= k[i];
        }
        let mut h = Sha256::new();
        h.update(ipad);
        h.update(msg);
        let inner = h.finalize();
        let mut h = Sha256::new();
        h.update(opad);
        h.update(inner);
        h.finalize().into()
    }
}

fn valid_kind(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 32
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// The bytes of a frame on the wire.
pub fn encode(secret: &[u8], f: &Frame) -> Result<Vec<u8>, String> {
    if !valid_kind(&f.kind) {
        return Err(format!("bad record kind {:?}", f.kind));
    }
    if f.body.len() > MAX_BODY {
        return Err("record too large".into());
    }
    let mut v = format!("HASY1 {} {} {}\n", f.kind, f.generation, f.body.len()).into_bytes();
    v.extend_from_slice(&f.body);
    let mac = hmac(secret, &v);
    v.extend_from_slice(&mac);
    Ok(v)
}

/// Read and verify one frame. Errors never include the body.
pub fn decode<R: Read>(secret: &[u8], r: &mut R) -> Result<Frame, String> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while head.len() < 96 {
        r.read_exact(&mut b).map_err(|e| format!("header: {e}"))?;
        head.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
    }
    if head.last() != Some(&b'\n') {
        return Err("header too long".into());
    }
    let line = std::str::from_utf8(&head[..head.len() - 1]).map_err(|_| "header not utf-8")?;
    let p: Vec<&str> = line.split(' ').collect();
    if p.len() != 4 || p[0] != "HASY1" || !valid_kind(p[1]) {
        return Err("not a record".into());
    }
    let generation: u64 = p[2].parse().map_err(|_| "bad generation")?;
    let len: usize = p[3].parse().map_err(|_| "bad length")?;
    if len > MAX_BODY {
        return Err("record too large".into());
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).map_err(|e| format!("body: {e}"))?;
    let mut mac = [0u8; 32];
    r.read_exact(&mut mac).map_err(|e| format!("mac: {e}"))?;
    let mut signed = head.clone();
    signed.extend_from_slice(&body);
    let want = hmac(secret, &signed);
    // constant-time compare
    let diff = want
        .iter()
        .zip(mac.iter())
        .fold(0u8, |a, (x, y)| a | (x ^ y));
    if diff != 0 {
        return Err("bad signature".into());
    }
    Ok(Frame {
        kind: p[1].to_string(),
        generation,
        body,
    })
}

/// Milliseconds since the epoch: the generation of a record this member sends now.
pub fn now_generation() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Send one record. Connect and write are bounded by `timeout`.
pub fn send(peer: SocketAddr, secret: &[u8], f: &Frame, timeout: Duration) -> Result<(), String> {
    let bytes = encode(secret, f)?;
    let mut s =
        TcpStream::connect_timeout(&peer, timeout).map_err(|e| format!("connect {peer}: {e}"))?;
    s.set_write_timeout(Some(timeout)).ok();
    s.write_all(&bytes).map_err(|e| format!("write: {e}"))?;
    s.flush().ok();
    Ok(())
}

/// Where a received record of `kind` lives under `dir`.
pub fn record_path(dir: &Path, kind: &str) -> PathBuf {
    dir.join(kind)
}

/// The generation of the record held for `kind` (0 when none).
pub fn held_generation(dir: &Path, kind: &str) -> u64 {
    std::fs::read_to_string(dir.join(format!("{kind}.gen")))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

/// Store a received frame when it is newer than the held one. `Ok(true)` = stored, `Ok(false)` = older or equal (dropped).
pub fn store(dir: &Path, f: &Frame) -> std::io::Result<bool> {
    if f.generation <= held_generation(dir, &f.kind) {
        return Ok(false);
    }
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{}.tmp", f.kind));
    std::fs::write(&tmp, &f.body)?;
    std::fs::rename(&tmp, dir.join(&f.kind))?;
    // the generation file is written last: a reader that sees the new generation sees the new body
    let gt = dir.join(format!("{}.gen.tmp", f.kind));
    std::fs::write(&gt, f.generation.to_string())?;
    std::fs::rename(&gt, dir.join(format!("{}.gen", f.kind)))?;
    Ok(true)
}

/// Accept records until `stop` is set. Blocking; run it in a thread. A connection that sends garbage, a wrong signature or too
/// slowly is closed (2 s read timeout) and the loop goes on.
pub fn serve(
    listener: TcpListener,
    secret: Vec<u8>,
    dir: PathBuf,
    stop: &std::sync::atomic::AtomicBool,
    mut on_store: impl FnMut(&Frame),
) {
    listener.set_nonblocking(true).ok();
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut s, _)) => {
                s.set_nonblocking(false).ok();
                s.set_read_timeout(Some(Duration::from_secs(2))).ok();
                if let Ok(f) = decode(&secret, &mut s) {
                    if matches!(store(&dir, &f), Ok(true)) {
                        on_store(&f);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(g: u64) -> Frame {
        Frame {
            kind: KIND_WAN.into(),
            generation: g,
            body: b"{\"ip4\":\"198.51.100.20\"}".to_vec(),
        }
    }

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        let m = hmac(b"Jefe", b"what do ya want for nothing?");
        let hex: String = m.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn roundtrip_and_tampering() {
        let w = encode(b"s3cret", &frame(7)).unwrap();
        assert_eq!(decode(b"s3cret", &mut &w[..]).unwrap(), frame(7));
        assert_eq!(decode(b"other", &mut &w[..]).unwrap_err(), "bad signature");
        for i in 0..w.len() {
            let mut t = w.clone();
            t[i] ^= 1;
            assert!(decode(b"s3cret", &mut &t[..]).is_err(), "byte {i} flipped");
        }
        assert!(
            decode(b"s3cret", &mut &w[..w.len() - 1]).is_err(),
            "truncated"
        );
    }

    #[test]
    fn refuses_bad_kind_and_oversize() {
        let mut f = frame(1);
        f.kind = "a b".into();
        assert!(encode(b"k", &f).is_err());
        let hdr = format!("HASY1 x 1 {}\n", MAX_BODY + 1);
        assert_eq!(
            decode(b"k", &mut hdr.as_bytes()).unwrap_err(),
            "record too large"
        );
    }

    #[test]
    fn only_a_newer_generation_replaces_the_held_record() {
        let d = tempfile::tempdir().unwrap();
        assert!(store(d.path(), &frame(10)).unwrap());
        assert!(!store(d.path(), &frame(10)).unwrap(), "replay");
        assert!(!store(d.path(), &frame(9)).unwrap(), "reordered");
        let mut newer = frame(11);
        newer.body = b"new".to_vec();
        assert!(store(d.path(), &newer).unwrap());
        assert_eq!(
            std::fs::read(record_path(d.path(), KIND_WAN)).unwrap(),
            b"new"
        );
        assert_eq!(held_generation(d.path(), KIND_WAN), 11);
    }

    #[test]
    fn serve_stores_a_signed_record_and_ignores_forgeries() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let d = tempfile::tempdir().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (s2, dir2) = (stop.clone(), d.path().to_path_buf());
        let h = std::thread::spawn(move || serve(l, b"k".to_vec(), dir2, &s2, |_| {}));
        send(addr, b"wrong", &frame(100), Duration::from_secs(2)).unwrap();
        send(addr, b"k", &frame(6), Duration::from_secs(2)).unwrap();
        for _ in 0..100 {
            if held_generation(d.path(), KIND_WAN) == 6 {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        h.join().unwrap();
        assert_eq!(
            held_generation(d.path(), KIND_WAN),
            6,
            "the forged generation 100 never won"
        );
    }
}
