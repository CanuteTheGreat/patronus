//! Connection rate benchmarking - new connections per second

use anyhow::Result;
use colored::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionRateResult {
    pub duration_secs: u64,
    pub total_connections: u64,
    pub successful_connections: u64,
    pub failed_connections: u64,
    pub connections_per_second: f64,
}

impl ConnectionRateResult {
    pub fn print(&self) {
        println!(
            "{}",
            "Connection Rate Benchmark Results".bright_cyan().bold()
        );
        println!("{}", "================================".bright_cyan());
        println!("Total Connections:      {}", self.total_connections);
        println!(
            "Successful:             {}",
            self.successful_connections.to_string().bright_green()
        );
        println!("Failed:                 {}", self.failed_connections);
        println!();
        println!(
            "{}",
            format!("Connections/sec:        {:.0}", self.connections_per_second)
                .bright_green()
                .bold()
        );
        println!();
    }
}

pub struct ConnectionRateBench {
    duration_secs: u64,
    workers: usize,
    target: Option<String>,
}

impl ConnectionRateBench {
    pub fn new(duration_secs: u64, workers: usize, target: Option<String>) -> Self {
        Self {
            duration_secs,
            workers,
            target,
        }
    }

    /// Measured: complete TCP connects per second from `workers` parallel tasks. With no target
    /// a listener on 127.0.0.1 is used (no router in the path).
    pub async fn run(&self) -> Result<ConnectionRateResult> {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::sync::Arc;
        anyhow::ensure!(self.workers > 0, "--workers must be at least 1");
        anyhow::ensure!(self.duration_secs > 0, "--duration must be at least 1");
        let addr = match &self.target {
            Some(t) => t.clone(),
            None => crate::net::spawn_echo().await?.to_string(),
        };
        println!(
            "Connection rate: {} workers, {} s, target {addr}",
            self.workers, self.duration_secs
        );
        let ok = Arc::new(AtomicU64::new(0));
        let bad = Arc::new(AtomicU64::new(0));
        let end = std::time::Instant::now() + std::time::Duration::from_secs(self.duration_secs);
        let mut tasks = Vec::new();
        for _ in 0..self.workers {
            let (ok, bad, addr) = (ok.clone(), bad.clone(), addr.clone());
            tasks.push(tokio::spawn(async move {
                while std::time::Instant::now() < end {
                    match tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    {
                        Ok(Ok(_)) => ok.fetch_add(1, Ordering::Relaxed),
                        _ => bad.fetch_add(1, Ordering::Relaxed),
                    };
                }
            }));
        }
        for t in tasks {
            let _ = t.await;
        }
        let (ok, bad) = (ok.load(Ordering::Relaxed), bad.load(Ordering::Relaxed));
        Ok(ConnectionRateResult {
            duration_secs: self.duration_secs,
            total_connections: ok + bad,
            successful_connections: ok,
            failed_connections: bad,
            connections_per_second: ok as f64 / self.duration_secs as f64,
        })
    }
}
