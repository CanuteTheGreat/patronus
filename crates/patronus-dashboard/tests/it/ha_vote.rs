//! Leader-vote behaviour of the HA election (CI jobs 335222 / 335427: "no
//! stable leader elected" after 45 s on `ha_replication`).
//!
//! Every scenario is repeated `HA_VOTE_RUNS` times (default 3; the proof run
//! uses 50) and prints `HA_VOTE_METRIC ...` lines with the time to a leader.
//! `HA_VOTE_BUSY=<n>` adds n CPU-burning threads; the CPU-starved scenario
//! is meant to run under `docker run --cpus=1`.

use patronus_dashboard::{
    ha::{
        cluster::{ClusterState, NodeRole},
        election::{
            HeartbeatRequest, HeartbeatResponse, LeaderElection, VoteRequest, VoteResponse,
        },
        replication::ReplicationLog,
    },
    state::AppState,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A vote must be decided within this long. Deliberately the same order as
/// the old limit would never be needed: a healthy cluster decides in a few
/// election timeouts.
const DECIDE_LIMIT: Duration = Duration::from_secs(20);

fn runs() -> usize {
    std::env::var("HA_VOTE_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3)
}

struct Node {
    id: String,
    ha: Arc<LeaderElection>,
    server: tokio::task::JoinHandle<()>,
    _state: Arc<AppState>,
    _dir: tempfile::TempDir,
}

impl Drop for Node {
    fn drop(&mut self) {
        self.ha.stop();
        self.server.abort();
    }
}

/// A peer that accepts the TCP connection and never answers.
struct HungPeer {
    addr: String,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for HungPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
async fn hung_peer() -> HungPeer {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok((s, _)) = l.accept().await {
                held.push(s); // keep it open, never read, never answer
            }
        }
    });
    HungPeer { addr, task }
}

/// Build `real` nodes that also know `extra` peer addresses and start them
/// back to back (the election objects are created right before `start`, so
/// every node's clock starts at the same instant). Returns the start instant.
async fn build_and_start(
    real: usize,
    extra: &[String],
    timeout: Duration,
    hb: Duration,
) -> (Vec<Node>, Instant) {
    let mut listeners = Vec::new();
    for _ in 0..real {
        listeners.push(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
    }
    let addrs: Vec<String> = listeners
        .iter()
        .map(|l| l.local_addr().unwrap().to_string())
        .collect();
    // Phase 1 (slow): databases.
    let mut prepared = Vec::new();
    for listener in listeners {
        let dir = tempfile::tempdir().unwrap();
        let state = AppState::new(dir.path().join("d.db").to_str().unwrap())
            .await
            .unwrap();
        prepared.push((listener, dir, state));
    }
    // Phase 2 (fast): election objects, servers, start.
    let mut nodes = Vec::new();
    let t0 = Instant::now();
    for (i, (listener, dir, mut state)) in prepared.into_iter().enumerate() {
        let id = format!("node{}", i + 1);
        let mut peers: Vec<String> = addrs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, a)| a.clone())
            .collect();
        peers.extend(extra.iter().cloned());
        let ha = Arc::new(
            LeaderElection::new_with_durations(
                Arc::new(ClusterState::new(id.clone())),
                id.clone(),
                addrs[i].parse().unwrap(),
                peers,
                timeout,
                hb,
            )
            .with_advertise_addr(addrs[i].clone())
            .with_replication(
                ReplicationLog::open(dir.path().join("replog")).unwrap(),
                state.state_machine.clone(),
            ),
        );
        state.ha = Some(ha.clone());
        let state = Arc::new(state);
        let app = patronus_dashboard::ha::rpc::routes().with_state(state.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ha.clone().start();
        nodes.push(Node {
            id,
            ha,
            server,
            _state: state,
            _dir: dir,
        });
    }
    (nodes, t0)
}

/// Wait for exactly one leader that every real node agrees on.
/// Returns (time to leader, time of the first candidate).
async fn wait_decided(nodes: &[Node], t0: Instant) -> (Duration, Option<Duration>) {
    let mut first_candidate = None;
    loop {
        if first_candidate.is_none() {
            for n in nodes {
                if n.ha.status().await.term > 0 {
                    first_candidate = Some(t0.elapsed());
                }
            }
        }
        let leaders: Vec<&Node> = nodes
            .iter()
            .filter(|n| n.ha.get_role() == NodeRole::Leader)
            .collect();
        if leaders.len() == 1 {
            let mut agree = true;
            for n in nodes {
                if n.ha.status().await.leader_id.as_deref() != Some(leaders[0].id.as_str()) {
                    agree = false;
                }
            }
            if agree {
                return (t0.elapsed(), first_candidate);
            }
        }
        if t0.elapsed() > Duration::from_secs(4) && t0.elapsed().as_millis() % 1000 < 6 {
            for n in nodes {
                let st = n.ha.status().await;
                println!(
                    "HA_VOTE_STUCK t={}ms {} role={:?} term={} leader={:?} voted_for={:?}",
                    t0.elapsed().as_millis(),
                    n.id,
                    st.role,
                    st.term,
                    st.leader_id,
                    st.voted_for
                );
            }
        }
        assert!(
            t0.elapsed() < DECIDE_LIMIT,
            "undecided vote: no stable leader after {:?}",
            DECIDE_LIMIT
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn busy_threads(n: usize) -> (Arc<AtomicBool>, Vec<std::thread::JoinHandle<()>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let hs = (0..n)
        .map(|_| {
            let s = stop.clone();
            std::thread::spawn(move || {
                let mut x = 1u64;
                while !s.load(Ordering::Relaxed) {
                    x = std::hint::black_box(x.wrapping_mul(6364136223846793005).wrapping_add(1));
                }
            })
        })
        .collect();
    (stop, hs)
}

async fn three_nodes_same_instant(label: &str, busy: usize) {
    let (stop, hs) = busy_threads(busy);
    let mut times = Vec::new();
    for run in 0..runs() {
        let (nodes, t0) = build_and_start(
            3,
            &[],
            Duration::from_millis(1000),
            Duration::from_millis(200),
        )
        .await;
        let (d, _) = wait_decided(&nodes, t0).await;
        println!(
            "HA_VOTE_METRIC test={label} run={run} leader_ms={}",
            d.as_millis()
        );
        times.push(d.as_millis());
    }
    stop.store(true, Ordering::Relaxed);
    for h in hs {
        let _ = h.join();
    }
    let mean = times.iter().sum::<u128>() / times.len() as u128;
    println!(
        "HA_VOTE_METRIC test={label} runs={} mean_ms={mean} max_ms={}",
        times.len(),
        times.iter().max().unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_started_at_the_same_instant_elect_a_leader() {
    three_nodes_same_instant("same_instant", 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_elect_a_leader_on_a_cpu_starved_host() {
    let busy = std::env::var("HA_VOTE_BUSY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);
    three_nodes_same_instant("cpu_starved", busy).await;
}

/// Defect 2: a peer that accepts and never answers must not delay a
/// candidate that already holds a majority.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hung_peer_does_not_delay_a_majority_winner() {
    let timeout = Duration::from_millis(1000);
    let hung = hung_peer().await;
    let mut gaps = Vec::new();
    for run in 0..runs() {
        let (nodes, t0) = build_and_start(
            2,
            std::slice::from_ref(&hung.addr),
            timeout,
            Duration::from_millis(200),
        )
        .await;
        let (d, cand) = wait_decided(&nodes, t0).await;
        let gap = d - cand.unwrap_or(d);
        println!(
            "HA_VOTE_METRIC test=hung_peer run={run} leader_ms={} candidate_to_leader_ms={}",
            d.as_millis(),
            gap.as_millis()
        );
        gaps.push(gap);
    }
    gaps.sort();
    let median = gaps[gaps.len() / 2];
    assert!(
        median < timeout / 3,
        "winner waited for the hung peer: median candidate->leader {median:?}"
    );
}

/// Defect 1: the timeout is drawn once per timer reset, so it is uniform over
/// `base..2*base`. Redrawing on every 50 ms tick (smallest draw wins) makes
/// the start times a Rayleigh-like clump just after `base`: only ~22 % of the
/// nodes start in the second half of the window instead of 50 %, so nodes
/// vote almost together and split again and again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn election_timeout_is_drawn_once_per_reset() {
    let base = Duration::from_millis(600);
    let mut nodes = Vec::new();
    for i in 0..120 {
        let id = format!("n{i}");
        // Peers refuse the connection at once, so nobody can win.
        nodes.push(Arc::new(LeaderElection::new_with_durations(
            Arc::new(ClusterState::new(id.clone())),
            id,
            "127.0.0.1:9".parse().unwrap(),
            vec!["127.0.0.1:1".into(), "127.0.0.1:2".into()],
            base,
            Duration::from_millis(200),
        )));
    }
    let t0 = Instant::now();
    for n in &nodes {
        n.clone().start();
    }
    let mut first: Vec<Option<Duration>> = vec![None; nodes.len()];
    while first.iter().any(|f| f.is_none()) && t0.elapsed() < Duration::from_secs(5) {
        for (i, n) in nodes.iter().enumerate() {
            if first[i].is_none() && n.status().await.term > 0 {
                first[i] = Some(t0.elapsed());
            }
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    for n in &nodes {
        n.stop();
    }
    let v: Vec<Duration> = first
        .into_iter()
        .map(|f| f.expect("node never started a vote"))
        .collect();
    let late = v.iter().filter(|d| **d >= base + base / 2).count() as f64 / v.len() as f64;
    println!("HA_VOTE_METRIC test=timer_spread late_fraction={late:.2}");
    assert!(late >= 0.36, "only {:.0}% of the nodes voted in the second half of the window (uniform: 50%, redraw per tick: ~22%)", late * 100.0);
}

/// Defect 3a: voted_for must survive a restart, or a node can vote twice in
/// one term and two leaders can win it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn voted_for_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::new(dir.path().join("d.db").to_str().unwrap())
        .await
        .unwrap();
    let mk = || {
        LeaderElection::new_with_durations(
            Arc::new(ClusterState::new("v".into())),
            "v".into(),
            "127.0.0.1:9".parse().unwrap(),
            vec!["127.0.0.1:1".into(), "127.0.0.1:2".into()],
            Duration::from_secs(5),
            Duration::from_secs(1),
        )
        .with_replication(
            ReplicationLog::open(dir.path().join("replog")).unwrap(),
            state.state_machine.clone(),
        )
    };
    let vr = |c: &str| VoteRequest {
        term: 7,
        candidate_id: c.into(),
        last_log_index: 0,
        last_log_term: 0,
    };
    let a = mk();
    assert!(a.handle_vote_request(vr("a")).await.vote_granted);
    drop(a);
    let b = mk();
    assert!(
        !b.handle_vote_request(vr("b")).await.vote_granted,
        "granted a second vote in term 7 after restart"
    );
    assert!(
        b.handle_vote_request(vr("a")).await.vote_granted,
        "same candidate may ask again"
    );
}

/// Defect 3b: two candidates of the same new term asking at the same time
/// must not both get this node's vote.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_candidates_get_one_vote() {
    for i in 0..20000u64 {
        let e = Arc::new(LeaderElection::new_with_durations(
            Arc::new(ClusterState::new("v".into())),
            "v".into(),
            "127.0.0.1:9".parse().unwrap(),
            vec!["127.0.0.1:1".into(), "127.0.0.1:2".into()],
            Duration::from_secs(5),
            Duration::from_secs(1),
        ));
        let req = |c: &str| VoteRequest {
            term: 1 + i,
            candidate_id: c.into(),
            last_log_index: 0,
            last_log_term: 0,
        };
        let (e1, e2) = (e.clone(), e.clone());
        let (r1, r2) = (req("a"), req("b"));
        let (x, y) = tokio::join!(
            tokio::spawn(async move { e1.handle_vote_request(r1).await }),
            tokio::spawn(async move { e2.handle_vote_request(r2).await })
        );
        assert!(
            !(x.unwrap().vote_granted && y.unwrap().vote_granted),
            "double vote in one term (iteration {i})"
        );
    }
}

/// Defect 3c: one dead peer must not hold back heartbeats to the healthy one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dead_peer_does_not_hold_back_heartbeats() {
    use axum::{routing::post, Json, Router};
    let stamps: Arc<Mutex<Vec<Instant>>> = Arc::new(Mutex::new(Vec::new()));
    let s2 = stamps.clone();
    let app = Router::new()
        .route(
            "/ha/vote",
            post(|Json(r): Json<VoteRequest>| async move {
                Json(VoteResponse {
                    term: r.term,
                    vote_granted: true,
                })
            }),
        )
        .route(
            "/ha/heartbeat",
            post(move |Json(r): Json<HeartbeatRequest>| {
                let s = s2.clone();
                async move {
                    s.lock().unwrap().push(Instant::now());
                    Json(HeartbeatResponse {
                        term: r.term,
                        success: true,
                        match_index: 0,
                        last_log_index: 0,
                    })
                }
            }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let healthy = l.local_addr().unwrap().to_string();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    let hung = hung_peer().await;
    let hb = Duration::from_millis(100);
    let e = Arc::new(LeaderElection::new_with_durations(
        Arc::new(ClusterState::new("L".into())),
        "L".into(),
        "127.0.0.1:9".parse().unwrap(),
        vec![healthy, hung.addr.clone()],
        Duration::from_millis(800),
        hb,
    ));
    e.clone().start();
    let t0 = Instant::now();
    while !e.is_leader() {
        assert!(t0.elapsed() < DECIDE_LIMIT, "leader never elected");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    stamps.lock().unwrap().clear();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    e.stop();
    srv.abort();
    let s = stamps.lock().unwrap().clone();
    assert!(
        s.len() >= 5,
        "healthy peer got only {} heartbeats in 2.5 s",
        s.len()
    );
    let max_gap = s.windows(2).map(|w| w[1] - w[0]).max().unwrap();
    println!(
        "HA_VOTE_METRIC test=heartbeat_gap beats={} max_gap_ms={}",
        s.len(),
        max_gap.as_millis()
    );
    assert!(
        max_gap < hb * 4,
        "healthy peer waited {max_gap:?} between heartbeats (interval {hb:?})"
    );
}
