//! Stopping the web service: TERM / INT end it in a few seconds and never in the middle of a write.
//!
//! Before this module patronus-web had no signal handling at all: a TERM killed it wherever it was
//! (a request that had changed the store and not yet pushed it to the appliers, a commit-confirm
//! that was armed and not yet recorded), and a restart waited for nothing. Now:
//!
//! 1. TERM / INT call [`trigger`]. From then on [`is_stopping`] is true and every long-lived
//!    response (the log event stream, websockets) ends at once ([`until_stop`], [`wait`]).
//! 2. A request that changes something (anything but GET / HEAD / OPTIONS) is counted by
//!    [`write_guard`] while its handler runs. New ones are refused with 503 + `Retry-After`
//!    once the service is stopping; the running ones are finished, not cut.
//! 3. The listeners stop accepting and close idle connections (hyper graceful shutdown);
//!    [`drain`] waits for the counted writes (at most [`write_grace`]) and for the listeners
//!    (at most [`READ_GRACE`] after the writes), then the process ends with status 0.
//!
//! The init scripts give the service longer than the grace (`retry="TERM/30/KILL/5"`,
//! `TimeoutStopSec=35`), so KILL only ever meets a process that is already stuck.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::Request;
use axum::http::{header, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tokio::sync::{watch, Notify};

/// How long running writes may take to finish after the stop was asked for (env
/// `PATRONUS_WEB_STOP_GRACE_SECS`, default 25; the init scripts wait 30).
pub fn write_grace() -> Duration {
    Duration::from_secs(
        std::env::var("PATRONUS_WEB_STOP_GRACE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|v| (1..=600).contains(v))
            .unwrap_or(25),
    )
}

/// What the listeners get to close their connections once no write is running.
pub const READ_GRACE: Duration = Duration::from_secs(3);

struct Inner {
    stop: watch::Sender<bool>,
    writes: AtomicUsize,
    idle: Notify,
}

fn inner() -> &'static Arc<Inner> {
    static I: OnceLock<Arc<Inner>> = OnceLock::new();
    I.get_or_init(|| {
        Arc::new(Inner {
            stop: watch::channel(false).0,
            writes: AtomicUsize::new(0),
            idle: Notify::new(),
        })
    })
}

/// The service was asked to stop.
pub fn is_stopping() -> bool {
    *inner().stop.borrow()
}

/// Start the stop (what TERM / INT do; tests call it too).
pub fn trigger() {
    inner().stop.send_replace(true);
}

/// Back to normal operation: for tests that run several servers in one process.
#[cfg(test)]
pub fn reset() {
    inner().stop.send_replace(false);
}

/// Resolves when the stop was asked for (at once when it already was).
pub async fn wait() {
    let mut rx = inner().stop.subscribe();
    let _ = rx.wait_for(|s| *s).await;
}

/// End a stream when the stop is asked for: the connection of an open event stream must not keep
/// the service alive.
pub fn until_stop<S: futures::Stream>(s: S) -> impl futures::Stream<Item = S::Item> {
    futures::StreamExt::take_until(s, wait())
}

/// Number of writes running now.
pub fn writes_running() -> usize {
    inner().writes.load(Ordering::SeqCst)
}

/// Held while a write runs; dropping it tells [`drain`].
pub struct WriteGuard(());

impl WriteGuard {
    pub fn begin() -> Self {
        inner().writes.fetch_add(1, Ordering::SeqCst);
        WriteGuard(())
    }
}

impl Drop for WriteGuard {
    fn drop(&mut self) {
        if inner().writes.fetch_sub(1, Ordering::SeqCst) == 1 {
            inner().idle.notify_waiters();
        }
    }
}

/// Wait until no write is running; false when `max` passed first.
pub async fn writes_done(max: Duration) -> bool {
    let end = tokio::time::Instant::now() + max;
    loop {
        let n = inner().idle.notified();
        tokio::pin!(n);
        n.as_mut().enable();
        if writes_running() == 0 {
            return true;
        }
        if tokio::time::timeout_at(end, n).await.is_err() {
            return writes_running() == 0;
        }
    }
}

/// The middleware: a request that changes something is counted while it runs, and refused once the
/// service is stopping (the client retries against the restarted service).
pub async fn write_guard(req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    // count first, look second: a stop that starts in between sees the count and waits for us
    let guard = WriteGuard::begin();
    if is_stopping() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            "patronus-web is restarting, try again in a few seconds\n",
        )
            .into_response();
    }
    let resp = next.run(req).await;
    drop(guard);
    resp
}

/// Wait for TERM or INT, then start the stop.
pub async fn on_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let (mut term, mut int) = match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(t), Ok(i)) => (t, i),
        (Err(e), _) | (_, Err(e)) => {
            tracing::error!("cannot listen for TERM/INT: {e}");
            return std::future::pending().await;
        }
    };
    tokio::select! {
        _ = term.recv() => tracing::info!("TERM received: stopping"),
        _ = int.recv() => tracing::info!("INT received: stopping"),
    }
    trigger();
}

/// After the stop was asked for: wait for the running writes, then tell the listeners to close
/// (`close`), giving idle connections [`READ_GRACE`]. Returns how it went, for the log.
pub async fn drain(close: impl Fn(Duration)) -> &'static str {
    wait().await;
    // streams and idle connections go now; a request that is still running is not cut by this
    close(write_grace() + READ_GRACE);
    if writes_done(write_grace()).await {
        "stopped cleanly"
    } else {
        "a write was still running at the end of the grace period"
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// the stop state is process-wide: tests that use it take turns
    pub(crate) static SERIAL: Mutex<()> = Mutex::new(());

    #[tokio::test]
    async fn writes_are_counted_and_waited_for() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        assert!(writes_done(Duration::from_millis(10)).await);
        let g = WriteGuard::begin();
        assert_eq!(writes_running(), 1);
        assert!(!writes_done(Duration::from_millis(50)).await);
        let t = tokio::spawn(async { writes_done(Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(g);
        assert!(t.await.unwrap());
        assert_eq!(writes_running(), 0);
    }

    #[tokio::test]
    async fn a_stream_ends_when_the_stop_is_asked_for() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        reset();
        let s = until_stop(futures::stream::pending::<u8>());
        tokio::pin!(s);
        let t = tokio::time::timeout(Duration::from_millis(100), futures::StreamExt::next(&mut s));
        assert!(t.await.is_err(), "no stop: the stream stays open");
        trigger();
        let end = tokio::time::timeout(Duration::from_secs(2), futures::StreamExt::next(&mut s))
            .await
            .expect("the stream ends at once");
        assert!(end.is_none());
        reset();
    }
}
