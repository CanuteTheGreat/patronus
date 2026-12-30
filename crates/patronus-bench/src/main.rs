// patronus-bench config structs intentionally carry every CLI-facing knob
// (interval_secs, duration_secs, workers, etc.) for forward-compat and
// self-documenting `--help` output even where a given benchmark subcommand
// doesn't yet read every field internally — allow dead_code at crate level
// rather than scattering #[allow] across each partially-wired struct.
#![allow(dead_code)]

use anyhow::Result;
use clap::{Parser, Subcommand};
use colored::*;

mod connection_rate;
mod cpu_memory;
mod firewall_rules;
mod latency;
mod nat_performance;
mod net;
mod report;
mod throughput;
mod vpn_throughput;

use connection_rate::ConnectionRateBench;
use cpu_memory::ResourceBench;
use latency::LatencyBench;
use report::BenchmarkReport;
use throughput::ThroughputBench;

#[derive(Parser)]
#[command(name = "patronus-bench")]
#[command(about = "Patronus Firewall Performance Benchmarking Suite", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the measured benchmarks (throughput, latency, connection rate, resources)
    All {
        /// Output file for results
        #[arg(short, long, default_value = "benchmark-results.json")]
        output: String,

        /// Duration in seconds for each test
        #[arg(short, long, default_value = "30")]
        duration: u64,
    },

    /// Measure TCP throughput on this machine (loopback, no router in the path)
    Throughput {
        /// Size of each write in bytes
        #[arg(short, long, default_value = "1500")]
        packet_size: usize,

        /// Duration in seconds
        #[arg(short, long, default_value = "30")]
        duration: u64,
    },

    /// Measure TCP round-trip time to an echo server
    Latency {
        /// Echo server HOST:PORT [default: a local one on 127.0.0.1]
        #[arg(short, long)]
        target: Option<String>,

        /// Number of pings
        #[arg(short, long, default_value = "1000")]
        count: usize,

        /// Packet size in bytes
        #[arg(short, long, default_value = "64")]
        size: usize,
    },

    /// Measure new TCP connections per second
    ConnectionRate {
        /// Server HOST:PORT to connect to [default: a local one on 127.0.0.1]
        #[arg(short, long)]
        target: Option<String>,

        /// Duration in seconds
        #[arg(short, long, default_value = "30")]
        duration: u64,

        /// Number of parallel workers
        #[arg(short, long, default_value = "4")]
        workers: usize,
    },

    /// Sample CPU and memory use of this machine
    Resources {
        /// Monitoring duration in seconds
        #[arg(short, long, default_value = "60")]
        duration: u64,

        /// Sample interval in seconds
        #[arg(short, long, default_value = "1")]
        interval: u64,
    },

    /// Removed: firewall rule benchmark (it printed made-up numbers)
    #[command(hide = true)]
    FirewallRules {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        _rest: Vec<String>,
    },

    /// Removed: NAT benchmark (it printed made-up numbers)
    #[command(hide = true)]
    Nat {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        _rest: Vec<String>,
    },

    /// Removed: VPN benchmark (it printed made-up numbers)
    #[command(hide = true)]
    Vpn {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        _rest: Vec<String>,
    },

    /// Compare with pfSense/OPNsense
    Compare {
        /// Path to competitor results JSON
        #[arg(short, long)]
        competitor_results: String,

        /// Run benchmarks first
        #[arg(long)]
        run_first: bool,
    },

    /// Generate benchmark report
    Report {
        /// Input JSON file
        #[arg(short, long)]
        input: String,

        /// Output format (html, markdown, pdf)
        #[arg(short, long, default_value = "html")]
        format: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();

    println!(
        "{}",
        "Patronus Firewall Performance Benchmarking Suite"
            .bright_cyan()
            .bold()
    );
    println!(
        "{}",
        "==============================================".bright_cyan()
    );
    println!();

    match cli.command {
        Commands::All { output, duration } => {
            run_all_benchmarks(&output, duration).await?;
        }
        Commands::Throughput {
            packet_size,
            duration,
        } => {
            let bench = ThroughputBench::new(packet_size, duration);
            let result = bench.run().await?;
            result.print();
        }
        Commands::Latency {
            count,
            size,
            target,
        } => {
            let bench = LatencyBench::new(count, size, target);
            let result = bench.run().await?;
            result.print();
        }
        Commands::ConnectionRate {
            duration,
            workers,
            target,
        } => {
            let bench = ConnectionRateBench::new(duration, workers, target);
            let result = bench.run().await?;
            result.print();
        }
        Commands::Resources { duration, interval } => {
            let bench = ResourceBench::new(duration, interval);
            let result = bench.run().await?;
            result.print();
        }
        Commands::FirewallRules { .. } | Commands::Nat { .. } | Commands::Vpn { .. } => {
            eprintln!(
                "error: this benchmark was removed: it printed fixed numbers and measured nothing.\n\
                 To measure forwarding, NAT or VPN speed put two machines on both sides of the router\n\
                 and run `iperf3 -s` on one and `iperf3 -c <address>` on the other.\n\
                 What patronus-bench measures for real: throughput, latency, connection-rate, resources."
            );
            std::process::exit(2);
        }
        Commands::Compare {
            competitor_results,
            run_first,
        } => {
            if run_first {
                run_all_benchmarks("patronus-results.json", 30).await?;
            }
            compare_results("patronus-results.json", &competitor_results)?;
        }
        Commands::Report { input, format } => {
            generate_report(&input, &format)?;
        }
    }

    Ok(())
}

async fn run_all_benchmarks(output: &str, duration: u64) -> Result<()> {
    println!("{}", "Running comprehensive benchmark suite...".yellow());
    println!();

    let mut report = BenchmarkReport::new();

    // 1. Throughput
    println!("{}", "1. Testing packet throughput...".bright_green());
    let throughput = ThroughputBench::new(1500, duration);
    report.throughput = Some(throughput.run().await?);

    // 2. Latency
    println!("{}", "2. Testing latency...".bright_green());
    let latency = LatencyBench::new(1000, 64, None);
    report.latency = Some(latency.run().await?);

    // 3. Connection rate
    println!("{}", "3. Testing connection rate...".bright_green());
    let conn_rate = ConnectionRateBench::new(duration, 4, None);
    report.connection_rate = Some(conn_rate.run().await?);

    // 4. Resources
    println!("{}", "4. Monitoring CPU/memory usage...".bright_green());
    let resources = ResourceBench::new(duration.max(1), 1);
    report.resources = Some(resources.run().await?);

    // Save results
    report.save(output)?;

    println!();
    println!(
        "{}",
        format!("✓ All benchmarks complete! Results saved to: {}", output)
            .bright_green()
            .bold()
    );

    // Print summary
    report.print_summary();

    Ok(())
}

fn compare_results(patronus_file: &str, competitor_file: &str) -> Result<()> {
    let patronus = BenchmarkReport::load(patronus_file)?;
    let competitor = BenchmarkReport::load(competitor_file)?;

    println!("{}", "Performance Comparison".bright_cyan().bold());
    println!("{}", "====================".bright_cyan());
    println!();

    patronus.compare(&competitor);

    Ok(())
}

fn generate_report(input: &str, format: &str) -> Result<()> {
    let report = BenchmarkReport::load(input)?;

    match format {
        "html" => report.export_html("benchmark-report.html")?,
        "markdown" => report.export_markdown("benchmark-report.md")?,
        "pdf" => report.export_pdf("benchmark-report.pdf")?,
        _ => anyhow::bail!("Unsupported format: {}", format),
    }

    println!(
        "{}",
        format!("✓ Report generated: benchmark-report.{}", format).bright_green()
    );

    Ok(())
}
