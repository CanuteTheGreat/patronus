//! Dry-run scope: code that would change the running system (appliers, nft)
//! checks [`active`] and does nothing inside [`scope`].
//!
//! Used by staged apply: the web UI replays the staged requests against a
//! scratch copy of the configuration to show the difference. Everything that
//! writes to the configuration store of that copy runs as usual; everything
//! that would touch the kernel, a daemon or the real store's appliers is
//! skipped. A task-local, so it follows the request through `.await`s but not
//! into `tokio::spawn`ed tasks (a spawned task is a fresh scope).

use std::future::Future;

tokio::task_local! {
    static DRY: bool;
}

/// Is the current task inside a dry-run scope?
pub fn active() -> bool {
    DRY.try_with(|d| *d).unwrap_or(false)
}

/// Run `f` as a dry run.
pub async fn scope<F: Future>(f: F) -> F::Output {
    DRY.scope(true, f).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_scope_covers_awaits_and_ends_with_the_future() {
        assert!(!active());
        scope(async {
            assert!(active());
            tokio::task::yield_now().await;
            assert!(active());
        })
        .await;
        assert!(!active());
    }
}
