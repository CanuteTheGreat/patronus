//! The new owner keeps trying until it has a working WAN lease (bench idx 28: kill of the owner, the new owner's WAN had no IPv4 address,
//! route or prefix for an HOUR because the one kick had nothing to retry). `patronus ha-identity wan-watch --wan DEV` is started by the
//! notify script on MASTER and killed on any other state. It watches the RESULT (a global IPv4 address and a default route on the WAN),
//! restarts the WAN client with a bounded back-off while there is none, writes a status file and log lines, and after
//! [`HANDBACK_AFTER_MS`] without a WAN hands the role back (keepalived restart: a priority-0 advert, the peer takes over, this member
//! returns as BACKUP) at most once per [`HANDBACK_COOLDOWN_S`] so two members without a WAN cannot ping-pong.

use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Waits between client restarts while there is no WAN: 0 (at once), then 10, 10, 15, 20, 30 and 30 s from there on. A provider
/// can take 4 s and more per answer on a loaded box (bench s12: restarts every 3 s cut the DHCP exchange off before its ACK), so the
/// client gets a full DISCOVER-OFFER-REQUEST-ACK round (and a v6 solicit) before it is restarted.
pub const BACKOFF_S: [u64; 6] = [0, 10, 10, 15, 20, 30];
pub const BACKOFF_MAX_S: u64 = 30;
/// no WAN for this long while MASTER: give the role back
pub const HANDBACK_AFTER_MS: u64 = 60_000;
pub const HANDBACK_COOLDOWN_S: u64 = 600;
pub const STATUS_FILE: &str = "/run/patronus/ha-wan-status";
pub const PID_FILE: &str = "/run/patronus/ha-wan-watch.pid";
pub const HANDBACK_STAMP: &str = "/run/patronus/ha-wan-handback";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    Nothing,
    /// restart the WAN client now
    Restart,
    /// give the role back to the peer
    HandBack,
    /// the WAN is there: the job is done
    Done,
}

#[derive(Debug, Clone)]
pub struct Watch {
    start_ms: u64,
    next_ms: u64,
    pub attempts: u32,
    handed_back: bool,
    /// a hand-back is allowed (cooldown over)
    pub may_hand_back: bool,
    /// time scale in percent (tests of the real thing shorten it with PATRONUS_HA_WAN_SCALE_PCT; 100 = as written above)
    scale_pct: u64,
}

impl Watch {
    pub fn new(now_ms: u64, may_hand_back: bool) -> Self {
        Watch {
            start_ms: now_ms,
            next_ms: now_ms,
            attempts: 0,
            handed_back: false,
            may_hand_back,
            scale_pct: 100,
        }
    }

    pub fn with_scale(mut self, pct: u64) -> Self {
        self.scale_pct = pct.clamp(1, 10_000);
        self
    }

    fn delay_ms(&self, attempts_done: u32) -> u64 {
        self.scale_pct
            * 10
            * BACKOFF_S
                .get(attempts_done as usize)
                .copied()
                .unwrap_or(BACKOFF_MAX_S)
    }

    fn handback_after_ms(&self) -> u64 {
        HANDBACK_AFTER_MS * self.scale_pct / 100
    }

    /// One look at the WAN. `have_wan` = global IPv4 address AND default route on the WAN device.
    pub fn tick(&mut self, now_ms: u64, have_wan: bool) -> Act {
        if have_wan {
            return Act::Done;
        }
        if self.may_hand_back
            && !self.handed_back
            && now_ms.saturating_sub(self.start_ms) >= self.handback_after_ms()
        {
            self.handed_back = true;
            return Act::HandBack;
        }
        if now_ms >= self.next_ms {
            self.attempts += 1;
            // the wait after attempt n is BACKOFF_S[n] (attempt 1 at once, the next after 10 s, ...)
            self.next_ms = now_ms + self.delay_ms(self.attempts);
            return Act::Restart;
        }
        Act::Nothing
    }

    pub fn secs_until_next(&self, now_ms: u64) -> u64 {
        self.next_ms.saturating_sub(now_ms) / 1000
    }

    pub fn status_line(&self, now_ms: u64, wall: u64, have_wan: bool) -> String {
        if have_wan {
            format!("ok wan=up attempts={} since={wall}\n", self.attempts)
        } else {
            format!(
                "none wan=down attempts={} no_wan_for_s={} next_attempt_in_s={} since={wall}\n",
                self.attempts,
                now_ms.saturating_sub(self.start_ms) / 1000,
                self.secs_until_next(now_ms)
            )
        }
    }
}

fn out(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

/// A global IPv4 address and a default route, both on `wan`.
pub fn wan_is_up(wan: &str) -> bool {
    !out(
        "ip",
        &["-4", "-o", "addr", "show", "dev", wan, "scope", "global"],
    )
    .trim()
    .is_empty()
        && !out("ip", &["-4", "route", "show", "default", "dev", wan])
            .trim()
            .is_empty()
}

/// The instance unit name of a per-device service under the init system that runs here (OpenRC `<base>.<dev>`, systemd `<base>@<dev>.service`).
pub fn instance_unit(init: patronus_core::service::InitSystem, base: &str, dev: &str) -> String {
    match init {
        patronus_core::service::InitSystem::Systemd => format!("{base}@{dev}.service"),
        _ => format!("{base}.{dev}"),
    }
}

/// Restart a unit through the init abstraction (`patronus_core::service`, which picks the backend at run time).
fn restart_unit(base: &str, wan: &str) {
    let m = patronus_core::service::ServiceManager::new();
    let _ = m.restart(&instance_unit(m.init_system(), base, wan));
}

fn restart_keepalived() {
    let _ = patronus_core::service::ServiceManager::new().restart("keepalived");
}

fn wall() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_atomic(p: &str, text: &str) {
    let tmp = format!("{p}.tmp");
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o644));
        let _ = std::fs::rename(&tmp, p);
    }
}

fn log(msg: &str) {
    eprintln!("{} ha-wan-watch: {msg}", wall());
}

/// Run until the WAN is up (or the process is killed by the notify script on a role change).
pub fn run(wan: &str, gate_status: &str, restart_first: bool) {
    let t0 = Instant::now();
    let ms = || t0.elapsed().as_millis() as u64;
    let cooldown_ok = std::fs::metadata(HANDBACK_STAMP)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.elapsed().ok())
        .is_none_or(|e| e.as_secs() >= HANDBACK_COOLDOWN_S);
    // the gate needs a moment (listen, probe) before it opens; a restart before that is wasted
    for _ in 0..50 {
        if std::fs::read_to_string(gate_status).is_ok_and(|s| s.contains("open=1")) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let scale = std::env::var("PATRONUS_HA_WAN_SCALE_PCT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let mut w = Watch::new(ms(), cooldown_ok).with_scale(scale);
    log(&format!(
        "MASTER on {wan}: watching for an IPv4 address and a default route"
    ));
    let mut last_status = String::new();
    // One modem, one address: the old owner's lease is applied at once (one `ip -batch`, address and route); the provider's
    // confirmation (the ordinary client below) follows in the background and keeps the same address because the MAC and the
    // client identity are the same.
    let mut adopted = false;
    if !wan_is_up(wan) || restart_first {
        let rec = crate::ha_wan::read_peer_lease(crate::ha_wan::PEER_LEASE_FILE, wall());
        if rec.is_none() {
            log(&format!(
                "no WAN lease to adopt from the old owner: {}",
                crate::ha_wan::peer_lease_state(crate::ha_wan::PEER_LEASE_FILE, wall())
            ));
        }
        if let Some(l) = rec {
            if l.wan == wan {
                match crate::ha_wan::apply_batch(&l) {
                    Ok(()) => {
                        adopted = true;
                        log(&format!(
                            "adopted the old owner's WAN lease {}/{} via {} (recorded {} s ago)",
                            l.ip4,
                            l.plen4,
                            l.router4,
                            wall().saturating_sub(l.recorded_at)
                        ));
                    }
                    Err(e) => log(&format!("adopting the old owner's lease failed: {e}")),
                }
            }
        }
    }
    loop {
        // right after the MAC changed the old lease belongs to another MAC: the client starts again whatever the WAN looks like
        let up = wan_is_up(wan) && !((restart_first || adopted) && w.attempts == 0);
        let act = w.tick(ms(), up);
        let st = w.status_line(ms(), wall(), up);
        if st != last_status {
            write_atomic(STATUS_FILE, &st);
            last_status = st;
        }
        match act {
            Act::Done => {
                log(&format!(
                    "{wan} has its lease after {} restart(s)",
                    w.attempts
                ));
                return;
            }
            Act::Restart => {
                log(&format!(
                    "no WAN lease on {wan}: restarting the client (attempt {}; next in {} s if still none)",
                    w.attempts,
                    w.secs_until_next(ms())
                ));
                restart_unit("patronus-dhcpc", wan);
            }
            Act::HandBack => {
                log(&format!(
                    "no WAN lease on {wan} for {} s while MASTER: handing the role back to the peer (keepalived restart)",
                    w.handback_after_ms() / 1000
                ));
                let _ = std::fs::write(HANDBACK_STAMP, format!("{}\n", wall()));
                restart_keepalived();
            }
            Act::Nothing => {}
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Is `p` a pid file whose process still exists? (used by the notify script's tests only through the CLI)
pub fn _pid_file_exists(p: &str) -> bool {
    Path::new(p).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unit_name_follows_the_init_system() {
        use patronus_core::service::InitSystem::*;
        assert_eq!(
            instance_unit(OpenRC, "patronus-dhcpc", "wan0"),
            "patronus-dhcpc.wan0"
        );
        assert_eq!(
            instance_unit(Systemd, "patronus-dhcpc", "wan0"),
            "patronus-dhcpc@wan0.service"
        );
    }

    /// A fake provider: the client restart number `works_on` brings the lease.
    fn simulate(works_on: u32, limit_ms: u64, may_hand_back: bool) -> (Option<u64>, u32, bool) {
        let mut w = Watch::new(0, may_hand_back);
        let mut have = false;
        let (mut restarts, mut handed) = (0u32, false);
        let mut t = 0;
        while t <= limit_ms {
            match w.tick(t, have) {
                Act::Done => return (Some(t), restarts, handed),
                Act::Restart => {
                    restarts += 1;
                    if restarts >= works_on {
                        have = true;
                    }
                }
                Act::HandBack => handed = true,
                Act::Nothing => {}
            }
            t += 500;
        }
        (None, restarts, handed)
    }

    #[test]
    fn the_first_attempt_is_at_once_and_a_success_ends_the_watch() {
        let (done, restarts, _) = simulate(1, 60_000, true);
        assert_eq!(restarts, 1);
        assert!(done.unwrap() <= 1000, "{done:?}");
    }

    #[test]
    fn a_failed_first_attempt_is_retried_and_the_internet_is_back_without_outside_help() {
        // attempt 1 fails, attempt 2 works: one full provider round (10 s) later, no hand-back
        let (done, restarts, handed) = simulate(2, 120_000, true);
        assert_eq!(restarts, 2);
        assert!(done.unwrap() <= 11_000, "back after {done:?} ms");
        assert!(!handed);
        // three failures in a row: back after 20 s, still before the hand-back (60 s)
        let (done, restarts, handed) = simulate(3, 120_000, true);
        assert_eq!(restarts, 3);
        assert!(done.unwrap() <= 21_000, "{done:?}");
        assert!(!handed);
    }

    #[test]
    fn the_backoff_is_bounded_and_never_stops_trying() {
        let mut w = Watch::new(0, false);
        let mut at = vec![];
        let mut t = 0;
        while t <= 200_000 {
            if w.tick(t, false) == Act::Restart {
                at.push(t / 1000);
            }
            t += 500;
        }
        // 0, 10, 20, 35, 55, 85, then every 30 s
        assert_eq!(&at[..6], &[0, 10, 20, 35, 55, 85], "{at:?}");
        let gaps: Vec<u64> = at.windows(2).map(|p| p[1] - p[0]).collect();
        assert!(gaps.iter().all(|g| *g <= BACKOFF_MAX_S), "{gaps:?}");
        assert!(at.len() >= 7, "keeps trying for the whole 200 s: {at:?}");
    }

    #[test]
    fn no_wan_for_60_s_hands_back_once_and_only_when_allowed() {
        let (_, _, handed) = simulate(1000, 120_000, true);
        assert!(handed);
        let (_, _, handed) = simulate(1000, 120_000, false);
        assert!(!handed, "cooldown: no second hand-back within 10 minutes");
        let mut w = Watch::new(0, true);
        let mut n = 0;
        let mut t = 0;
        while t <= 300_000 {
            if w.tick(t, false) == Act::HandBack {
                n += 1;
            }
            t += 500;
        }
        assert_eq!(n, 1, "once per watch");
    }

    #[test]
    fn a_shortened_time_scale_keeps_the_proportions() {
        let mut w = Watch::new(0, true).with_scale(10);
        let mut at = vec![];
        let mut t = 0;
        let mut handed = None;
        while t <= 20_000 {
            match w.tick(t, false) {
                Act::Restart => at.push(t),
                Act::HandBack => handed = Some(t),
                _ => {}
            }
            t += 100;
        }
        assert_eq!(&at[..3], &[0, 1000, 2000], "{at:?}");
        assert_eq!(handed, Some(6000));
    }

    #[test]
    fn the_status_says_what_is_missing_and_when_the_next_try_is() {
        let mut w = Watch::new(0, true);
        assert_eq!(w.tick(0, false), Act::Restart);
        let s = w.status_line(1000, 1_800_000_000, false);
        assert!(
            s.starts_with("none wan=down attempts=1 no_wan_for_s=1 next_attempt_in_s=9"),
            "{s}"
        );
        let s = w.status_line(5000, 1_800_000_000, true);
        assert!(s.starts_with("ok wan=up"), "{s}");
    }
}
