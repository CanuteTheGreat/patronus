//! Packet throughput benchmarking
//!
//! Measures maximum packet forwarding rate (packets per second)
//! and bandwidth (bits per second) for various packet sizes.

use anyhow::Result;
use colored::*;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThroughputResult {
    pub packet_size: usize,
    pub duration_secs: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_per_second: f64,
    pub megabits_per_second: f64,
    pub packet_loss_percent: f64,
}

impl ThroughputResult {
    pub fn print(&self) {
        println!("{}", "Throughput Benchmark Results".bright_cyan().bold());
        println!("{}", "===========================".bright_cyan());
        println!("Packet Size:        {} bytes", self.packet_size);
        println!("Duration:           {} seconds", self.duration_secs);
        println!(
            "Packets Sent:       {}",
            self.packets_sent.to_string().bright_yellow()
        );
        println!(
            "Packets Received:   {}",
            self.packets_received.to_string().bright_yellow()
        );
        println!(
            "Packet Loss:        {}%",
            format!("{:.2}", self.packet_loss_percent).bright_red()
        );
        println!();
        println!("{}", "Performance Metrics:".bright_green());
        println!(
            "  Packets/sec:      {}",
            format!("{:.0}", self.packets_per_second)
                .bright_green()
                .bold()
        );
        println!(
            "  Throughput:       {} Mbps",
            format!("{:.2}", self.megabits_per_second)
                .bright_green()
                .bold()
        );
        println!();
    }
}

pub struct ThroughputBench {
    packet_size: usize,
    duration: Duration,
}

impl ThroughputBench {
    pub fn new(packet_size: usize, duration_secs: u64) -> Self {
        Self {
            packet_size,
            duration: Duration::from_secs(duration_secs),
        }
    }

    /// Measured: bytes written to a TCP sink on 127.0.0.1 in `duration` seconds, in writes of
    /// `packet_size` bytes, and bytes the sink actually read. This is this machine's TCP stack,
    /// not a forwarding test: no router is in the path.
    pub async fn run(&self) -> Result<ThroughputResult> {
        use tokio::io::AsyncWriteExt;
        anyhow::ensure!(self.packet_size > 0, "--packet-size must be at least 1");
        anyhow::ensure!(!self.duration.is_zero(), "--duration must be at least 1");
        println!("Starting throughput benchmark (TCP to a local sink on 127.0.0.1)...");
        println!("  Write size: {} bytes", self.packet_size);
        println!("  Duration: {} seconds", self.duration.as_secs());
        println!();
        let (addr, received) = crate::net::spawn_sink().await?;
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        let buf = vec![0x50u8; self.packet_size];
        let start = Instant::now();
        let mut packets_sent = 0u64;
        while start.elapsed() < self.duration {
            stream.write_all(&buf).await?;
            packets_sent += 1;
        }
        stream.shutdown().await?;
        let elapsed = start.elapsed();
        // let the sink drain what is in flight
        drop(stream);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let bytes_sent = packets_sent * self.packet_size as u64;
        let bytes_received = received
            .load(std::sync::atomic::Ordering::Relaxed)
            .min(bytes_sent);
        let packets_received = bytes_received / self.packet_size as u64;
        Ok(ThroughputResult {
            packet_size: self.packet_size,
            duration_secs: elapsed.as_secs().max(1),
            packets_sent,
            packets_received,
            bytes_sent,
            bytes_received,
            packets_per_second: packets_received as f64 / elapsed.as_secs_f64(),
            megabits_per_second: (bytes_received * 8) as f64 / elapsed.as_secs_f64() / 1e6,
            packet_loss_percent: (bytes_sent - bytes_received) as f64 / bytes_sent.max(1) as f64
                * 100.0,
        })
    }
}

/// Benchmark throughput with different packet sizes
pub async fn benchmark_packet_sizes(duration_secs: u64) -> Result<Vec<ThroughputResult>> {
    let packet_sizes = vec![64, 128, 256, 512, 1024, 1500, 9000]; // Including jumbo frames
    let mut results = Vec::new();

    for size in packet_sizes {
        println!(
            "{}",
            format!("Testing packet size: {} bytes", size).bright_yellow()
        );
        let bench = ThroughputBench::new(size, duration_secs);
        let result = bench.run().await?;
        results.push(result);
        println!();
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_throughput_benchmark() {
        let bench = ThroughputBench::new(1500, 1);
        let result = bench.run().await.unwrap();

        assert!(result.packets_sent > 0);
        assert!(result.packets_per_second > 0.0);
        assert!(result.megabits_per_second > 0.0);
    }
}
