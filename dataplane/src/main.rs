//! veil: the VEIL Shield data plane.
//!
//! ```sh
//! veil                       # 127.0.0.1:8787 → api.anthropic.com, enforce, audit to stdout
//! veil -c veil.toml          # routes, mode and audit file from a config
//! veil -c veil.toml --check  # check the config and exit
//! veil --monitor             # change nothing, log what enforce would do
//! ```

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use tokio::net::TcpListener;
use veil::audit::Audit;
use veil::config::{Config, Mode};
use veil::proxy::{self, Proxy};

#[derive(Parser)]
#[command(
    version,
    about = "VEIL Shield: an inline firewall for agent traffic to model APIs"
)]
struct Args {
    /// Config file (TOML). Without one, everything goes to the Anthropic API.
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Check the config, print what it does, and exit.
    #[arg(long)]
    check: bool,
    /// Forward everything unchanged and log what enforce mode would do.
    #[arg(long)]
    monitor: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let text = match &args.config {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => return fail(format!("{}: {e}", path.display())),
        },
        None => String::new(),
    };
    let mut cfg = match Config::parse(&text) {
        Ok(c) => c,
        Err(e) => return fail(format!("config: {e}")),
    };
    if args.monitor {
        cfg.mode = Mode::Monitor;
    }
    for w in cfg.warnings() {
        eprintln!("veil: warning: {w}");
    }
    let mode = match cfg.mode {
        Mode::Enforce => "enforce",
        Mode::Monitor => "monitor",
    };
    eprintln!(
        "veil: {mode} mode, listening on {}, audit to {}",
        cfg.listen,
        if cfg.audit == "-" {
            "stdout"
        } else {
            &cfg.audit
        }
    );
    for r in &cfg.routes {
        eprintln!("veil:   {} → {} ({:?})", r.prefix, r.upstream, r.format);
    }
    if args.check {
        return ExitCode::SUCCESS;
    }

    let listener = match TcpListener::bind(cfg.listen).await {
        Ok(l) => l,
        Err(e) => return fail(format!("listen on {}: {e}", cfg.listen)),
    };
    let (audit, writer) = match Audit::start(&cfg.audit) {
        Ok(a) => a,
        Err(e) => return fail(format!("audit log {}: {e}", cfg.audit)),
    };
    let proxy = Proxy::new(cfg, audit);
    proxy::serve(listener, proxy, shutdown()).await;
    // Every Audit handle is gone once the connections are: the writer
    // drains the queue and ends.
    if tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .is_err()
    {
        eprintln!("veil: the audit log did not finish writing in 5s");
    }
    eprintln!("veil: stopped");
    ExitCode::SUCCESS
}

async fn shutdown() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
    eprintln!("veil: shutting down, letting answers in flight finish");
}

fn fail(msg: String) -> ExitCode {
    eprintln!("veil: {msg}");
    ExitCode::FAILURE
}
