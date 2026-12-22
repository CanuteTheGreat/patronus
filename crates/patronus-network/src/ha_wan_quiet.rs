//! Independent WAN-quiet probe for one WAN NIC (`patronus ha-fence wan-quiet`, the `quiet_probe` hook).
//!
//! A standby member has exactly one NIC on the modem bridge and no host help. The probe only LISTENS: it
//! never transmits (the egress gate stays closed, and the probe refuses to run without it), so it can never
//! put a second MAC on the modem. It brings the link up, waits for carrier and listens for `window_ms`.
//!
//! It succeeds only with all of:
//!  * the egress gate table exists (fail safe: no gate, no probe),
//!  * the member is not the owner (the probe must never touch an owner's link),
//!  * carrier came up,
//!  * at least one frame from SOMEONE ELSE arrived (the listener demonstrably works: on the real WAN the
//!    upstream router advertises every 1-3 s, so a window above the longest gap proves a live medium),
//!  * no frame with the shared MAC as source arrived that we did not send.
//!
//! It proves that no broadcast/multicast/flooded frame of the shared MAC crossed this NIC's bridge port in the
//! window. It cannot prove that an owner which only talks unicast to a learned modem port is gone (the bridge does
//! not flood those to us), nor that the owner is not merely paused. Promotion therefore also needs the sync
//! link silent for the fence timeout, and a frozen owner is fenced by its own resume watchdog, not by this probe.

use std::process::Command;
use std::time::{Duration, Instant};

pub const DEFAULT_WINDOW_MS: u64 = 5000;
const CARRIER_WAIT_MS: u64 = 2500;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// frames received (not ours) from any other source
    pub foreign: u32,
    /// frames received (not ours) whose source is the shared MAC
    pub shared: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Quiet,
    OwnerSeen,
    Deaf,
}

pub fn judge(t: Tally) -> Verdict {
    if t.shared > 0 {
        Verdict::OwnerSeen
    } else if t.foreign == 0 {
        Verdict::Deaf
    } else {
        Verdict::Quiet
    }
}

/// Classify one received Ethernet frame (`outgoing`: the kernel marked it as ours).
pub fn classify(frame: &[u8], outgoing: bool, mac: &[u8; 6], t: &mut Tally) {
    if outgoing || frame.len() < 14 {
        return;
    }
    if frame[6..12] == mac[..] {
        t.shared += 1;
    } else {
        t.foreign += 1;
    }
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = s
        .split(':')
        .filter_map(|x| u8::from_str_radix(x, 16).ok())
        .collect();
    if s.split(':').count() != 6 {
        return None;
    }
    v.try_into().ok()
}

fn sys(dev: &str, f: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/class/net/{dev}/{f}"))
        .ok()
        .map(|s| s.trim().to_string())
}

fn link(dev: &str, up: bool) -> bool {
    Command::new("ip")
        .args(["link", "set", "dev", dev, if up { "up" } else { "down" }])
        .status()
        .is_ok_and(|s| s.success())
}

fn gate_present() -> bool {
    Command::new("nft")
        .args(["list", "table", "netdev", "patronus_ha_fence"])
        .output()
        .is_ok_and(|o| o.status.success())
}

fn is_owner() -> bool {
    std::fs::read_to_string(crate::ha_fence::FENCE_FILE)
        .map(|t| crate::ha_fence::State::parse(&t).phase == crate::ha_fence::Phase::Owner)
        .unwrap_or(false)
}

/// Restores the link state unless the member became owner meanwhile.
struct Restore<'a> {
    dev: &'a str,
    was_up: bool,
}

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        if !self.was_up && !is_owner() {
            link(self.dev, false);
        }
    }
}

pub fn run(dev: &str, mac: &str, window_ms: u64) -> Result<Tally, String> {
    let mac = parse_mac(mac).ok_or("invalid shared MAC")?;
    if !(500..=60_000).contains(&window_ms) {
        return Err("window must be 500-60000 ms".into());
    }
    if sys(dev, "address").is_none() {
        return Err(format!("{dev}: no such device"));
    }
    if !gate_present() {
        return Err("egress gate missing: refusing to listen on an unfenced WAN".into());
    }
    if is_owner() {
        return Err("this member is the WAN owner".into());
    }
    let was_up = sys(dev, "flags")
        .and_then(|f| u32::from_str_radix(f.trim_start_matches("0x"), 16).ok())
        .is_some_and(|f| f & 1 != 0);
    let _restore = Restore { dev, was_up };
    let sock = crate::ha_fence_ctl::RawListener::open(dev).ok_or("cannot open packet socket")?;
    if !was_up && !link(dev, true) {
        return Err("link up failed".into());
    }
    // the listening window starts at carrier: the wait for the link does not count as silence
    let t0 = Instant::now();
    let mut t = Tally::default();
    let mut listen_from: Option<Instant> = None;
    loop {
        let carrier = sys(dev, "carrier").is_some_and(|c| c == "1");
        match (carrier, listen_from) {
            (true, None) => listen_from = Some(Instant::now()),
            (false, Some(l)) => {
                return Err(format!(
                    "carrier lost during the probe after {} ms (carrier={:?} operstate={:?} flags={:?})",
                    l.elapsed().as_millis(),
                    sys(dev, "carrier"),
                    sys(dev, "operstate"),
                    sys(dev, "flags")
                ))
            }
            (false, None) if t0.elapsed() > Duration::from_millis(CARRIER_WAIT_MS) => {
                return Err("no carrier".into())
            }
            _ => {}
        }
        sock.drain(|f, out| classify(f, out, &mac, &mut t));
        if t.shared > 0
            || listen_from.is_some_and(|l| l.elapsed() >= Duration::from_millis(window_ms))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if is_owner() {
        return Err("became owner during the probe".into());
    }
    match judge(t) {
        Verdict::Quiet => Ok(t),
        Verdict::OwnerSeen => Err(format!(
            "frame of the shared MAC heard ({} frames)",
            t.shared
        )),
        Verdict::Deaf => Err("heard nothing at all: the listener cannot be trusted".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x55];
    fn frame(src: [u8; 6]) -> Vec<u8> {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&src);
        f.extend_from_slice(&[0x86, 0xdd]);
        f
    }
    #[test]
    fn quiet_needs_foreign_traffic_and_no_shared_source() {
        let mut t = Tally::default();
        assert_eq!(judge(t), Verdict::Deaf);
        classify(&frame([0, 0x1c, 0x73, 0, 0, 0x99]), false, &MAC, &mut t);
        assert_eq!(judge(t), Verdict::Quiet);
        classify(&frame(MAC), false, &MAC, &mut t);
        assert_eq!(judge(t), Verdict::OwnerSeen);
    }
    #[test]
    fn own_transmissions_and_runts_do_not_count() {
        let mut t = Tally::default();
        classify(&frame(MAC), true, &MAC, &mut t);
        classify(&[0u8; 5], false, &MAC, &mut t);
        assert_eq!(t, Tally::default());
    }
    #[test]
    fn mac_parse_is_strict() {
        assert!(parse_mac("02:00:00:00:00:55").is_some());
        assert!(parse_mac("02:00:00:00:00").is_none());
        assert!(parse_mac("02:00:00:00:00:55:66").is_none());
    }
}
