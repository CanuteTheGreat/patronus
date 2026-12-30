//! Patronus CLI - Unified SD-WAN Management Interface

use clap::{FromArgMatches, Parser};
use std::path::PathBuf;

mod commands;
mod help;
#[cfg(test)]
mod surface_tests;
// the help standard checks (they need the features whose commands the HELP tables describe)
#[cfg(all(
    test,
    feature = "web",
    feature = "ha",
    feature = "guest",
    feature = "gitops",
    feature = "certs",
    feature = "plugins",
    feature = "uci-import",
    feature = "wifi-ap"
))]
mod help_tests;

// One file per command area in `src/areas/`; build.rs generates the module list, the
// `Commands` enum (flattened from each area's `Cmd`) and `dispatch`. A new area is one new
// file there, with no edit to this file (see the header of build.rs for the conventions).
mod areas {
    // the generated list of help tables is built with `push` calls under different cfgs
    #![allow(clippy::vec_init_then_push)]
    include!(concat!(env!("OUT_DIR"), "/areas.rs"));
}
use areas::Commands;

/// What the global options hand to every area's `run`.
pub(crate) struct Ctx {
    pub(crate) config: PathBuf,
    pub(crate) db: Option<PathBuf>,
}

#[derive(Parser)]
#[command(name = "patronus")]
#[command(about = "Patronus - firewall and router", long_about = None)]
#[command(disable_version_flag = true)]
#[command(next_help_heading = "Common options")]
struct Cli {
    /// Settings file of the older sample commands and of `web` [default: /etc/patronus/config.yaml]
    #[arg(
        short,
        long,
        default_value = "/etc/patronus/config.yaml",
        hide_default_value = true,
        value_name = "FILE"
    )]
    config: PathBuf,

    /// Print more detail while a command runs
    #[arg(short, long)]
    verbose: bool,

    /// Config store (SQLite) file [default: $PATRONUS_DB or /var/lib/patronus/config.db]
    #[arg(long, global = true, value_name = "FILE")]
    db: Option<PathBuf>,

    /// Show the version of this build
    #[arg(short = 'V', long)]
    version: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

/// `patronus ... | head` or `| grep -q`: when the reader goes away, end quietly like other Unix
/// tools (killed by SIGPIPE) instead of panicking in `println!` with "failed printing to
/// stdout: Broken pipe" (Rust starts programs with SIGPIPE ignored).
#[cfg(unix)]
fn restore_default_sigpipe() {
    // SAFETY: only resets the process-wide disposition of SIGPIPE to the default action; no
    // handler code runs and nothing in this program relies on SIGPIPE being ignored.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn restore_default_sigpipe() {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    restore_default_sigpipe();
    // Multi-call (embedded tier, feature `web-multicall`): invoked as
    // `patronus-web` (a link to this binary) it is the web UI server, so the
    // router image carries std, tokio, SQLite and the appliers once.
    #[cfg(feature = "web-multicall")]
    if std::env::args_os()
        .next()
        .and_then(|a| {
            std::path::Path::new(&a)
                .file_name()
                .map(|n| n == "patronus-web")
        })
        .unwrap_or(false)
    {
        let rest: Vec<String> = std::env::args().skip(1).collect();
        if let Some((text, code)) = patronus_web::server::cli_flags(&rest) {
            if code == 0 {
                print!("{text}");
            } else {
                eprint!("{text}");
            }
            std::process::exit(code);
        }
        patronus_web::server::init_tracing();
        // a server that could not start must end the process, not wait for the runtime's background tasks
        if let Err(e) = patronus_web::server::run().await {
            eprintln!("patronus-web: {e:#}");
            std::process::exit(1);
        }
        return Ok(());
    }
    // `patronus --version` / `-V`: version, channel, build time (Pacific) and commit of this build
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("{}", patronus_core::buildinfo::current().line("patronus"));
        return Ok(());
    }
    let matches = match help::command().try_get_matches() {
        Ok(m) => m,
        Err(e) => help::exit_with(e),
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => help::exit_with(e),
    };
    if cli.version {
        println!("{}", patronus_core::buildinfo::current().line("patronus"));
        return Ok(());
    }
    // `patronus` alone: the help (on stderr, like a missing argument) and exit 2, no parser error
    let Some(command) = cli.command else {
        eprint!("{}", help::plain_help(&mut help::command(), false));
        std::process::exit(2);
    };

    // Initialize logging. Logs go to stderr: stdout is the command's output
    // (`config export`, `config generations --json`, ... are piped and parsed).
    // A person at a terminal gets warnings and errors only (a first command on a fresh store
    // used to print 70 lines of migration messages); services and scripts (stderr is a log
    // file or a pipe) keep INFO. RUST_LOG overrides both, --verbose means DEBUG.
    use std::io::IsTerminal;
    let level = if cli.verbose {
        tracing::Level::DEBUG
    } else if std::io::stderr().is_terminal() {
        tracing::Level::WARN
    } else {
        tracing::Level::INFO
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level.to_string()));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    areas::dispatch(
        command,
        Ctx {
            config: cli.config,
            db: cli.db,
        },
    )
    .await?;

    Ok(())
}
