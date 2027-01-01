//! "Awake and confirmed": one shared answer to "may this member act on what it believed before it was paused?".
//!
//! Found by the fault 17 bench (whole-VM pause of the owner): a member that wakes up acts on its OLD belief before it has looked at the
//! present. Its WAN gate opens, its table is stale, its announcer moves the switch entry to it, its election timer promotes. Every such
//! component used to guess for itself; the answer is now one small state that all of them read.
//!
//! * `Unconfirmed` is set by whoever first sees that this member was away: the gate (foreign owner frames while open, a monotonic gap in its
//!   tick), the announcer (a gap in its loop, a foreign virtual-MAC frame while it holds the identity), the notify hook of a master that
//!   hears a lower-priority peer (`rxlower`).
//! * It ends with `confirm()`: written by the notify script when the connection table is committed (the peer answered and its bulk is
//!   complete) or, if no peer ever answers, by the bounded fallbacks here: a full master-down interval without any peer sign
//!   (`DEAD_PEER_MS`), or `MAX_MS` in every case (logged by the caller, never silent).
//! * While unconfirmed nobody announces, refreshes, reclaims, promotes or opens the WAN gate. A dead peer is taken over in the normal time
//!   (the fallback is the master-down interval, and a member that was never paused is never unconfirmed), and a lone member comes back by itself.
//!
//! The state lives in one file of the gate's control directory (`/run/patronus-ha/gate/awake`), so the notify script (shell), the gate, the
//! announcer thread and other processes (the election of the standby) read the same thing:
//! `confirmed` | `unconfirmed <unix_ms> <reason>` | `unconfirmed <unix_ms> <reason> peer`  (`peer`: a sign of the peer was heard since).
use std::path::Path;

/// Where the state lives (the gate control directory of the notify script).
pub const FILE_NAME: &str = "awake";
/// Without any sign of the peer for this long (a master-down interval: 3 adverts of 150 ms, skew, margin) an unconfirmed member that is
/// alone is confirmed: a dead peer must not hold it back.
pub const DEAD_PEER_MS: u64 = 1500;
/// Upper bound in every case: the resync asks for 3 s, the bulk and the commit follow.
pub const MAX_MS: u64 = 6000;
/// A gap between two rounds of a loop that should tick every 100 ms: above this the member was paused or starved (derived from the advert
/// interval: several adverts; a starved member only waits for the confirmation, it loses nothing else).
pub const GAP_MS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Awake {
    Confirmed,
    Unconfirmed {
        since_ms: u64,
        reason: String,
        peer_heard: bool,
    },
}

pub fn render(a: &Awake) -> String {
    match a {
        Awake::Confirmed => "confirmed\n".into(),
        Awake::Unconfirmed {
            since_ms,
            reason,
            peer_heard,
        } => format!(
            "unconfirmed {since_ms} {}{}\n",
            reason.replace(char::is_whitespace, "-"),
            if *peer_heard { " peer" } else { "" }
        ),
    }
}

pub fn parse(s: &str) -> Awake {
    let mut it = s.split_whitespace();
    if it.next() != Some("unconfirmed") {
        return Awake::Confirmed; // absent or unreadable: nothing to wait for
    }
    let Some(since_ms) = it.next().and_then(|x| x.parse().ok()) else {
        return Awake::Confirmed;
    };
    let reason = it.next().unwrap_or("?").to_string();
    Awake::Unconfirmed {
        since_ms,
        reason,
        peer_heard: it.next() == Some("peer"),
    }
}

/// May the member act now? `None` = yes; `Some(why)` = still waiting. The two bounds turn the wait into a yes by themselves.
/// Same as `waiting_with(a, now_ms, true)`: a resync is taken to be running, so a member that heard its peer waits for the confirmation.
pub fn waiting(a: &Awake, now_ms: u64) -> Option<String> {
    waiting_with(a, now_ms, true)
}

/// The file whose presence says "the connection table is being resynced right now" (written by the notify script when `ctresync` starts,
/// removed by `ctready` when it ends): the only thing a member that heard its peer still has to wait for.
pub const RESYNC_MARK: &str = "resyncing";

/// `waiting` that knows whether a resync is running. Found with the owner-frozen SIGSTOP lane (16 of 100 trials, gateway silent 6.3 s): an
/// owner paused 0.6 s, its peer took over for 0.3 s and yielded at the first advert of the thawed owner, so the owner never heard a
/// LOWER advert: no `rxlower`, no resync, nothing to confirm it, and it waited for `MAX_MS` with its peer heard, without announcing, while
/// the switch still pointed the virtual MAC at the peer. Without a running resync the wait ends after `DEAD_PEER_MS`, peer heard or not:
/// a resync that matters starts within an advert of the thaw (the peer master advertises every 100 ms), long before.
pub fn waiting_with(a: &Awake, now_ms: u64, resyncing: bool) -> Option<String> {
    let Awake::Unconfirmed {
        since_ms, reason, ..
    } = a
    else {
        return None;
    };
    let age = now_ms.saturating_sub(*since_ms);
    let peer = matches!(
        a,
        Awake::Unconfirmed {
            peer_heard: true,
            ..
        }
    );
    let soft_over = age >= DEAD_PEER_MS && !(peer && resyncing);
    if age >= MAX_MS || soft_over {
        None
    } else {
        Some(format!("unconfirmed since {age} ms ({reason})"))
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn write_atomic(dir: &Path, text: &str) {
    let tmp = dir.join("awake.tmp");
    if std::fs::write(&tmp, text).is_ok() {
        let _ = std::fs::rename(&tmp, dir.join(FILE_NAME));
    }
}

pub fn read(dir: &Path) -> Awake {
    std::fs::read_to_string(dir.join(FILE_NAME))
        .map(|s| parse(&s))
        .unwrap_or(Awake::Confirmed)
}

/// This member was away. An older unconfirmed state keeps its (earlier) time and reason.
pub fn mark_unconfirmed(dir: &Path, reason: &str) {
    if matches!(read(dir), Awake::Unconfirmed { .. }) {
        return;
    }
    write_atomic(
        dir,
        &render(&Awake::Unconfirmed {
            since_ms: now_ms(),
            reason: reason.into(),
            peer_heard: false,
        }),
    );
}

/// A sign of the peer (advert, beacon, foreign frame): from now on only the confirmation (or `MAX_MS`) ends the wait.
pub fn peer_heard(dir: &Path) {
    if let Awake::Unconfirmed {
        since_ms,
        reason,
        peer_heard: false,
    } = read(dir)
    {
        write_atomic(
            dir,
            &render(&Awake::Unconfirmed {
                since_ms,
                reason,
                peer_heard: true,
            }),
        );
    }
}

/// Confirmed now. The time is written behind the word (`confirmed <unix_ms>`): `parse` reads both forms as `Confirmed`, `confirmed_at` reads the time.
pub fn confirm(dir: &Path) {
    write_atomic(dir, &format!("confirmed {}\n", now_ms()));
}

/// A confirmation that arrived within this time BEFORE a gap was noticed was made after the member woke (the loop notices the gap within one
/// round, 100 ms, of the thaw; a confirmation from before the pause is at least `GAP_MS` older): the gap does not undo it.
pub const CONFIRM_SLACK_MS: u64 = 500;

/// When was the member last confirmed (the time in the file; `None` = no time, unconfirmed, or no file)?
pub fn confirmed_at(dir: &Path) -> Option<u64> {
    let s = std::fs::read_to_string(dir.join(FILE_NAME)).ok()?;
    let mut it = s.split_whitespace();
    if it.next() != Some("confirmed") {
        return None;
    }
    it.next().and_then(|x| x.parse().ok())
}

/// `mark_unconfirmed` for a gap of a loop (pause, starvation): skipped, `false`, when the member was confirmed after it woke (the take-over
/// notify of keepalived runs in the same instant as the loop that notices the gap, and nothing confirms a second time: the member
/// would wait for the bound, up to `MAX_MS`, with the gateway address held and not announced; found with the SIGSTOP lane, 4.6 to 7.5 s).
pub fn mark_unconfirmed_after_gap(dir: &Path, reason: &str) -> bool {
    mark_after_gap_at(dir, reason, now_ms())
}

fn mark_after_gap_at(dir: &Path, reason: &str, now: u64) -> bool {
    if confirmed_at(dir).is_some_and(|t| t <= now && now - t <= CONFIRM_SLACK_MS) {
        return false;
    }
    mark_unconfirmed(dir, reason);
    true
}

/// Is a resync running? The marker counts for `MAX_MS` only (a notify script that was killed leaves it behind).
fn resync_running(dir: &Path) -> bool {
    std::fs::metadata(dir.join(RESYNC_MARK))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|e| e.as_millis() < u128::from(MAX_MS))
}

/// `Some(why)` while the member must not act (announce, refresh, reclaim, promote, open the WAN).
pub fn must_wait(dir: &Path) -> Option<String> {
    waiting_with(&read(dir), now_ms(), resync_running(dir))
}

/// Did the loop that should tick every `period_ms` sleep for much longer (a pause of the process or the whole guest, or starvation)?
pub fn gap_detected(last: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    last.is_some_and(|l| now.duration_since(l).as_millis() as u64 >= GAP_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unc(since: u64, peer: bool) -> Awake {
        Awake::Unconfirmed {
            since_ms: since,
            reason: "gap".into(),
            peer_heard: peer,
        }
    }

    #[test]
    fn roundtrip_and_absent_means_confirmed() {
        for a in [Awake::Confirmed, unc(12345, false), unc(7, true)] {
            assert_eq!(parse(&render(&a)), a);
        }
        assert_eq!(parse(""), Awake::Confirmed);
        assert_eq!(parse("garbage"), Awake::Confirmed);
        assert_eq!(parse("unconfirmed x gap"), Awake::Confirmed);
    }

    #[test]
    fn a_member_that_heard_its_peer_waits_for_the_confirmation_up_to_max() {
        let a = unc(1000, true);
        assert!(
            waiting(&a, 1000 + DEAD_PEER_MS + 100).is_some(),
            "the peer is there: the dead-peer bound does not apply"
        );
        assert!(waiting(&a, 1000 + MAX_MS - 1).is_some());
        assert!(
            waiting(&a, 1000 + MAX_MS).is_none(),
            "bounded in every case"
        );
    }

    #[test]
    fn a_lone_member_comes_back_by_itself_after_a_master_down_interval() {
        let a = unc(1000, false);
        assert!(waiting(&a, 1000 + DEAD_PEER_MS - 1).is_some());
        assert!(
            waiting(&a, 1000 + DEAD_PEER_MS).is_none(),
            "a dead peer must not hold the member back"
        );
        assert!(waiting(&Awake::Confirmed, 0).is_none());
    }

    #[test]
    fn file_protocol_mark_hear_confirm() {
        let d = std::env::temp_dir().join(format!("ha-awake-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert!(must_wait(&d).is_none(), "no file: confirmed");
        mark_unconfirmed(&d, "gap");
        assert!(must_wait(&d).is_some());
        let first = read(&d);
        mark_unconfirmed(&d, "later reason");
        assert_eq!(read(&d), first, "the earliest mark stays");
        peer_heard(&d);
        assert!(matches!(
            read(&d),
            Awake::Unconfirmed {
                peer_heard: true,
                ..
            }
        ));
        confirm(&d);
        assert!(must_wait(&d).is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_long_gap_in_a_loop_is_a_pause() {
        let t = std::time::Instant::now();
        assert!(!gap_detected(None, t));
        assert!(!gap_detected(
            Some(t),
            t + std::time::Duration::from_millis(150)
        ));
        assert!(gap_detected(
            Some(t),
            t + std::time::Duration::from_millis(GAP_MS)
        ));
    }

    #[test]
    fn a_confirmation_right_before_the_gap_is_noticed_is_not_undone() {
        let d = std::env::temp_dir().join(format!("awake-gap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // the take-over notify confirmed 80 ms before the announcer loop noticed its gap
        std::fs::write(d.join(FILE_NAME), "confirmed 10000\n").unwrap();
        assert!(!mark_after_gap_at(&d, "reclaim-gap", 10080));
        assert_eq!(must_wait(&d), None, "no wait, nothing to confirm it again");
        // a confirmation from before the pause (older than the slack) does not protect a member that was away
        std::fs::write(d.join(FILE_NAME), "confirmed 10000\n").unwrap();
        assert!(mark_after_gap_at(
            &d,
            "reclaim-gap",
            10000 + CONFIRM_SLACK_MS + 1
        ));
        assert!(matches!(read(&d), Awake::Unconfirmed { .. }));
        // no confirmation time (old form, absent file): marked as before
        std::fs::write(d.join(FILE_NAME), "confirmed\n").unwrap();
        assert!(mark_after_gap_at(&d, "reclaim-gap", 10080));
        // the written form is read as confirmed
        confirm(&d);
        assert_eq!(read(&d), Awake::Confirmed);
        assert!(confirmed_at(&d).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The owner-frozen lane (16 of 100 trials, silence 6.3 s): peer heard, no resync ever started. Red before `waiting_with`
    /// (the member waited for `MAX_MS`), green after: it is released after `DEAD_PEER_MS`. A running resync still holds it up to `MAX_MS`.
    #[test]
    fn a_member_that_heard_its_peer_but_has_no_resync_running_is_released_after_the_soft_bound() {
        let d = std::env::temp_dir().join(format!("awake-soft-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let since = now_ms() - (DEAD_PEER_MS + 300);
        std::fs::write(
            d.join(FILE_NAME),
            format!("unconfirmed {since} reclaim-gap peer\n"),
        )
        .unwrap();
        assert_eq!(
            must_wait(&d),
            None,
            "no resync, {} ms after the mark: released",
            DEAD_PEER_MS + 300
        );
        std::fs::write(d.join(RESYNC_MARK), "").unwrap();
        assert!(
            must_wait(&d).is_some(),
            "a resync is running: it still waits for the confirmation"
        );
        let since = now_ms() - (MAX_MS + 100);
        std::fs::write(
            d.join(FILE_NAME),
            format!("unconfirmed {since} reclaim-gap peer\n"),
        )
        .unwrap();
        assert_eq!(
            must_wait(&d),
            None,
            "the hard bound holds with a resync running"
        );
        // within the soft bound nothing changes
        let since = now_ms() - 200;
        std::fs::write(
            d.join(FILE_NAME),
            format!("unconfirmed {since} reclaim-gap peer\n"),
        )
        .unwrap();
        std::fs::remove_file(d.join(RESYNC_MARK)).unwrap();
        assert!(must_wait(&d).is_some());
        let _ = std::fs::remove_dir_all(&d);
    }
}
