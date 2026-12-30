//! Latency benchmarking - measures packet round-trip time

use anyhow::Result;
use colored::*;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyResult {
    pub count: usize,
    pub packet_size: usize,
    pub min_us: f64,
    pub max_us: f64,
    pub mean_us: f64,
    pub median_us: f64,
    pub stddev_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
}

impl LatencyResult {
    pub fn print(&self) {
        println!("{}", "Latency Benchmark Results".bright_cyan().bold());
        println!("{}", "========================".bright_cyan());
        println!("Packet Count:       {}", self.count);
        println!("Packet Size:        {} bytes", self.packet_size);
        println!();
        println!("{}", "Latency Statistics (microseconds):".bright_green());
        println!("  Minimum:          {:.2} μs", self.min_us);
        println!("  Maximum:          {:.2} μs", self.max_us);
        println!("  Mean:             {:.2} μs", self.mean_us);
        println!("  Median:           {:.2} μs", self.median_us);
        println!("  Std Deviation:    {:.2} μs", self.stddev_us);
        println!("  95th Percentile:  {:.2} μs", self.p95_us);
        println!("  99th Percentile:  {:.2} μs", self.p99_us);
        println!();
    }
}

pub struct LatencyBench {
    count: usize,
    packet_size: usize,
    target: Option<String>,
}

impl LatencyBench {
    pub fn new(count: usize, packet_size: usize, target: Option<String>) -> Self {
        Self {
            count,
            packet_size,
            target,
        }
    }

    /// Measured: the time to send `packet_size` bytes to an echo server over TCP and read them
    /// back (a TCP round trip). With no target a local echo server on 127.0.0.1 is used, so
    /// the number is this machine's TCP stack, with no router in the path.
    pub async fn run(&self) -> Result<LatencyResult> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        anyhow::ensure!(self.count > 0, "--count must be at least 1");
        anyhow::ensure!(self.packet_size > 0, "--size must be at least 1");
        let addr = match &self.target {
            Some(t) => t.clone(),
            None => crate::net::spawn_echo().await?.to_string(),
        };
        println!("Starting latency benchmark (TCP round trip to {addr})...");
        println!("  Count: {}", self.count);
        println!("  Size: {} bytes", self.packet_size);
        if self.target.is_none() {
            println!("  (local echo server: no router in the path; use --target HOST:PORT of an echo server)");
        }
        println!();

        let mut stream = tokio::net::TcpStream::connect(&addr)
            .await
            .map_err(|e| anyhow::anyhow!("cannot connect to {addr}: {e}"))?;
        stream.set_nodelay(true)?;
        let out = vec![0x50u8; self.packet_size];
        let mut back = vec![0u8; self.packet_size];
        let mut latencies: Vec<f64> = Vec::with_capacity(self.count);
        for _ in 0..self.count {
            let start = Instant::now();
            stream.write_all(&out).await?;
            tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut back))
                .await
                .map_err(|_| {
                    anyhow::anyhow!("no answer from {addr} within 5 s (is it an echo server?)")
                })??;
            latencies.push(start.elapsed().as_secs_f64() * 1e6);
        }

        // Calculate statistics
        latencies.sort_by(|a, b| a.partial_cmp(b).unwrap());

        let min_us = latencies[0];
        let max_us = latencies[latencies.len() - 1];
        let mean_us = latencies.iter().sum::<f64>() / latencies.len() as f64;
        let median_us = latencies[latencies.len() / 2];

        // Standard deviation
        let variance = latencies
            .iter()
            .map(|v| {
                let diff = mean_us - v;
                diff * diff
            })
            .sum::<f64>()
            / latencies.len() as f64;
        let stddev_us = variance.sqrt();

        // Percentiles
        let p95_index = (latencies.len() as f64 * 0.95) as usize;
        let p99_index = (latencies.len() as f64 * 0.99) as usize;
        let p95_us = latencies[p95_index];
        let p99_us = latencies[p99_index];

        Ok(LatencyResult {
            count: self.count,
            packet_size: self.packet_size,
            min_us,
            max_us,
            mean_us,
            median_us,
            stddev_us,
            p95_us,
            p99_us,
        })
    }
}
