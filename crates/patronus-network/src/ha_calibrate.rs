//! HA v2 advert interval by measurement (design-v2.md section 3, PM decision D2): the interval is not taken from a list, it is
//! computed from how long THIS machine stalls.
//!
//! keepalived replaces a master after `3 x advert + skew` of silence (about `3.61 x advert` at priority 100, measured: advert 100 ms
//! tolerates a master stall of about 250 ms, 150 ms about 400 ms). A stall longer than that is a needless takeover: the gate keeps it
//! safe (never two owners) but clients see about a second of pause. So the advert must be at least
//! `stall x margin / TOLERANCE`, and the unplanned budget (worst case under 2.0 s) wants it small. Where both cannot hold, a
//! needless takeover is the worse error, and the result says so ([`Choice::meets_budget`] false) instead of hiding it.
//!
//! The measurement is a short sampling of the scheduler: sleep one tick, note how late the wake-up was, repeat. It runs once, at the
//! first start of HA v2 on a member that has no `ha.advert_ms` of its own and no stored measurement; the result is stored
//! (`ha.advert_ms.measured`) with the numbers it came from. `ha.advert_ms` set by the operator always wins.

use std::time::{Duration, Instant};

/// A master stall of up to `TOLERANCE x advert` is survived (measured, see above).
pub const TOLERANCE: f64 = 2.5;
/// Safety factor over the worst measured stall: the next stall may be longer than any seen in the window.
pub const MARGIN: f64 = 2.0;
/// Smallest and largest interval chosen (keepalived accepts 10..40950 ms; 100 ms is the smallest validated by the lab runs).
pub const MIN_MS: u32 = 100;
pub const MAX_MS: u32 = 1000;
/// Worst unplanned case must stay under 2.0 s: master-down may use about 0.6 s of it (design-v2.md section 3).
pub const MASTER_DOWN_BUDGET_MS: f64 = 600.0;
/// `3 x advert + skew` with skew = (256 - priority) / 256 x advert, at priority 100 (the lowest the pair normally uses).
pub const MASTER_DOWN_FACTOR: f64 = 3.0 + 156.0 / 256.0;

#[derive(Debug, Clone, PartialEq)]
pub struct Stats {
    pub window_ms: u64,
    pub tick_ms: u64,
    pub samples: u64,
    /// lateness of each wake-up beyond the tick, ms, sorted ascending
    pub late_ms: Vec<u64>,
}

impl Stats {
    pub fn from_gaps(window_ms: u64, tick_ms: u64, gaps_ms: &[u64]) -> Stats {
        let mut late: Vec<u64> = gaps_ms.iter().map(|g| g.saturating_sub(tick_ms)).collect();
        late.sort_unstable();
        Stats {
            window_ms,
            tick_ms,
            samples: gaps_ms.len() as u64,
            late_ms: late,
        }
    }

    pub fn max_ms(&self) -> u64 {
        self.late_ms.last().copied().unwrap_or(0)
    }

    /// The `q` quantile (0..1) of the lateness.
    pub fn quantile_ms(&self, q: f64) -> u64 {
        if self.late_ms.is_empty() {
            return 0;
        }
        let i = ((self.late_ms.len() as f64 - 1.0) * q).round() as usize;
        self.late_ms[i.min(self.late_ms.len() - 1)]
    }

    /// How many wake-ups were later than `ms`.
    pub fn count_over(&self, ms: u64) -> u64 {
        self.late_ms.iter().filter(|l| **l > ms).count() as u64
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Choice {
    pub advert_ms: u32,
    /// the stall the choice protects against, ms
    pub stall_ms: u64,
    /// master-down interval at this advert, ms
    pub master_down_ms: u32,
    /// master-down fits the 2.0 s unplanned budget
    pub meets_budget: bool,
    pub reason: String,
}

fn ceil10(v: f64) -> u32 {
    ((v / 10.0).ceil() as u32) * 10
}

/// Pure: the advert interval for a measured machine.
pub fn choose(stats: &Stats) -> Choice {
    // the worst stall seen, and never less than what the 99.9th percentile says (a short window may have missed the worst one)
    let stall = stats.max_ms().max(stats.quantile_ms(0.999));
    let want = ceil10(stall as f64 * MARGIN / TOLERANCE);
    let advert = want.clamp(MIN_MS, MAX_MS);
    let master_down = (f64::from(advert) * MASTER_DOWN_FACTOR).round() as u32;
    let meets = f64::from(master_down) <= MASTER_DOWN_BUDGET_MS;
    let reason = if want > MAX_MS {
        format!("stall {stall} ms needs {want} ms; capped at {MAX_MS} ms (this machine stalls too long for a safe failover)")
    } else if want <= MIN_MS {
        format!("stall {stall} ms: the smallest validated interval ({MIN_MS} ms) is already safe")
    } else if meets {
        format!("stall {stall} ms x {MARGIN} / {TOLERANCE} = {want} ms")
    } else {
        format!(
            "stall {stall} ms needs {advert} ms: master-down {master_down} ms is over the {MASTER_DOWN_BUDGET_MS} ms of the 2.0 s budget; a needless takeover is worse, so the interval is kept"
        )
    };
    Choice {
        advert_ms: advert,
        stall_ms: stall,
        master_down_ms: master_down,
        meets_budget: meets,
        reason,
    }
}

/// Measure: sleep `tick`, record the real gap, until `window` has passed. Blocking. `work` runs once per tick (the member's own
/// tasks are runnable too; a bare sleep loop on an idle core would see no contention at all).
pub fn measure(window: Duration, tick: Duration, mut work: impl FnMut()) -> Stats {
    let start = Instant::now();
    let mut last = start;
    let mut gaps = Vec::new();
    while start.elapsed() < window {
        work();
        std::thread::sleep(tick);
        let now = Instant::now();
        gaps.push(now.duration_since(last).as_millis() as u64);
        last = now;
    }
    Stats::from_gaps(window.as_millis() as u64, tick.as_millis() as u64, &gaps)
}

/// A little CPU work like a router's own tick (about 0.2 ms): keeps the sampler runnable and gives CPU throttling something to bite.
pub fn tick_work() {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for _ in 0..40_000 {
        x = x.rotate_left(7) ^ x.wrapping_mul(0x2545_f491_4f6c_dd1d);
    }
    std::hint::black_box(x);
}

/// One line per fact, the form stored next to the chosen value (`ha.advert_ms.measured`).
pub fn summary(stats: &Stats, c: &Choice) -> String {
    format!(
        "advert_ms={} stall_ms={} master_down_ms={} meets_budget={} window_ms={} samples={} p99_ms={} p999_ms={} max_ms={} over100={} over250={}",
        c.advert_ms,
        c.stall_ms,
        c.master_down_ms,
        c.meets_budget,
        stats.window_ms,
        stats.samples,
        stats.quantile_ms(0.99),
        stats.quantile_ms(0.999),
        stats.max_ms(),
        stats.count_over(100),
        stats.count_over(250),
    )
}

/// Parse the advert out of a stored summary.
pub fn parse_advert(summary: &str) -> Option<u32> {
    summary
        .split_whitespace()
        .find_map(|w| w.strip_prefix("advert_ms="))
        .and_then(|v| v.parse().ok())
        .filter(|v| (10..=40_950).contains(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(late: &[u64]) -> Stats {
        let gaps: Vec<u64> = late.iter().map(|l| l + 10).collect();
        Stats::from_gaps(10_000, 10, &gaps)
    }

    #[test]
    fn a_quiet_machine_gets_the_smallest_interval() {
        let c = choose(&stats(&[0, 1, 0, 2, 3, 1, 0]));
        assert_eq!(c.advert_ms, 100);
        assert!(c.meets_budget);
    }

    #[test]
    fn a_stalling_machine_gets_an_interval_that_survives_its_stall() {
        // 400 ms stall: 400 x 2 / 2.5 = 320 ms advert, tolerance 2.5 x 320 = 800 ms >= 2 x the stall
        let c = choose(&stats(&[1, 2, 400, 3]));
        assert_eq!(c.advert_ms, 320);
        assert!(f64::from(c.advert_ms) * TOLERANCE >= 2.0 * 400.0);
        assert!(
            !c.meets_budget,
            "master-down {} ms is over the budget",
            c.master_down_ms
        );
        assert!(c.reason.contains("needless takeover"));
    }

    #[test]
    fn the_interval_never_leaves_the_validated_range() {
        assert_eq!(choose(&stats(&[5_000])).advert_ms, MAX_MS);
        assert_eq!(choose(&stats(&[])).advert_ms, MIN_MS);
        let mid = choose(&stats(&[100])).advert_ms;
        assert!((MIN_MS..=MAX_MS).contains(&mid));
    }

    #[test]
    fn it_is_a_continuous_function_of_the_stall_not_a_list() {
        let mut seen = std::collections::BTreeSet::new();
        for stall in (0..=600).step_by(10) {
            seen.insert(choose(&stats(&[stall])).advert_ms);
        }
        assert!(seen.len() > 20, "{} distinct values", seen.len());
        let mut last = 0;
        for stall in (0..=600).step_by(10) {
            let a = choose(&stats(&[stall])).advert_ms;
            assert!(a >= last, "monotone in the stall");
            last = a;
        }
    }

    #[test]
    fn quantiles_and_counts() {
        let s = stats(&[0, 0, 0, 0, 0, 0, 0, 0, 120, 300]);
        assert_eq!(s.max_ms(), 300);
        assert_eq!(s.count_over(100), 2);
        assert_eq!(s.count_over(250), 1);
        assert_eq!(s.quantile_ms(0.5), 0);
    }

    #[test]
    fn the_summary_roundtrips_the_advert() {
        let s = stats(&[3, 250]);
        let c = choose(&s);
        assert_eq!(parse_advert(&summary(&s, &c)), Some(c.advert_ms));
        assert_eq!(parse_advert("advert_ms=5"), None);
        assert_eq!(parse_advert("nothing"), None);
    }

    #[test]
    fn measuring_returns_samples_for_the_window() {
        let s = measure(Duration::from_millis(200), Duration::from_millis(10), || {});
        assert!(s.samples >= 5, "{}", s.samples);
        assert_eq!(s.tick_ms, 10);
    }
}
