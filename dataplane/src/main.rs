//! veil: the VEIL Shield data plane.
//!
//! ```sh
//! veil                       # 127.0.0.1:8787 → api.anthropic.com, enforce, audit to stdout
//! veil -c veil.toml          # routes, mode and audit file from a config
//! veil -c veil.toml --check  # check the config and exit
//! veil --monitor             # change nothing, log what enforce would do
//!
//! veil mcp wrap --name fs -- npx @modelcontextprotocol/server-filesystem .
//! veil mcp pins              # what is pinned, and what waits for approval
//! veil mcp approve --name fs --tool read_file
//! ```

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use clap::Subcommand;
use std::sync::Arc;
use tokio::net::TcpListener;
use veil::audit::Audit;

use tokio::sync::{mpsc, oneshot};
use veil::classify::Classifier;
use veil::config::{Config, Mode};
use veil::control::{self, ControlClient};
use veil::mcp::Guard;
use veil::pins::Pins;
use veil::proxy::{self, Proxy};
use veil::shield::{ControlAuthorizer, Identity, Shield};
use veil::visible;

#[derive(Parser)]
#[command(
    version = env!("VEIL_VERSION_LINE"),
    about = "VEIL Shield: an inline firewall for agent traffic to model APIs"
)]
struct Args {
    /// Config file (TOML). Without one, everything goes to the Anthropic API.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// Check the config, print what it does, and exit.
    #[arg(long)]
    check: bool,
    /// Forward everything unchanged and log what enforce mode would do.
    #[arg(long, global = true)]
    monitor: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Score texts with the prompt-injection classifier, or measure it on a
    /// labelled set.
    Classify {
        /// The model directory, in place of the config's [classifier] model.
        #[arg(long)]
        model: Option<PathBuf>,
        /// A JSONL file of {"text": ..., "label": 0 or 1}: prints how the
        /// classifier does on it at several thresholds.
        #[arg(long)]
        eval: Option<PathBuf>,
        /// With --eval, print the N worst mistakes of each kind.
        #[arg(long, default_value_t = 0)]
        show: usize,
        /// Texts to score; without any, one per line from stdin.
        text: Vec<String>,
    },
    /// The MCP firewall.
    Mcp {
        #[command(subcommand)]
        cmd: McpCmd,
    },
}

#[derive(Subcommand)]
enum McpCmd {
    /// Run a stdio MCP server behind VEIL. Give the agent this command in
    /// place of the server's.
    Wrap {
        /// The server's name in pins, rules and the log.
        #[arg(long)]
        name: String,
        /// The agent this runs for (AgentShield): it logs in with --agent-key,
        /// and the control plane decides each tool call as this agent.
        #[arg(long, requires = "agent_key")]
        agent: Option<String>,
        /// The agent's private key file, as `veilctl agent keygen` writes it.
        #[arg(long, requires = "agent")]
        agent_key: Option<PathBuf>,
        /// The server's command, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Show pinned tools, and the ones waiting for approval.
    Pins {
        /// Only this server.
        #[arg(long)]
        name: Option<String>,
    },
    /// Approve a tool's new description, or a tool not seen before.
    Approve {
        #[arg(long)]
        name: String,
        /// The tool. Without it, every tool of the server waiting for approval.
        #[arg(long)]
        tool: Option<String>,
    },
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
    match args.cmd {
        Some(Cmd::Mcp { cmd }) => return mcp(cmd, cfg, &text, args.monitor).await,
        Some(Cmd::Classify {
            model,
            eval,
            show,
            text,
        }) => return classify(cfg, model, eval, show, text),
        None => {}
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
    if let Some(c) = &cfg.control {
        eprintln!(
            "veil: policy from {} as {}{}{}",
            c.url,
            c.name.as_deref().unwrap_or("this plane's token"),
            if c.audit {
                ", audit sent there too"
            } else {
                ""
            },
            if c.require {
                ", serving nothing until the first policy"
            } else {
                ""
            }
        );
    }
    if args.check {
        return ExitCode::SUCCESS;
    }

    let control = match connect(&cfg) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let (ship_tx, ship_rx) = mpsc::channel(10_000);
    let ships = control.as_ref().is_some_and(|(c, _)| c.audit);
    let (audit, writer) = match Audit::start_with(&cfg.audit, ships.then_some(ship_tx)) {
        Ok(a) => a,
        Err(e) => return fail(format!("audit log {}: {e}", cfg.audit)),
    };
    let classifier = match load(&cfg) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    let shield = match build_shield(&cfg, &control, None, None) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let listen = cfg.listen;
    let proxy = Proxy::with_shield(cfg, audit, classifier, shield);
    let mut shipper = None;
    let mut follower = None;
    let base = control::Base::shared(text.clone(), args.monitor);
    let reloader = args
        .config
        .clone()
        .map(|path| tokio::spawn(reload_on_hangup(path, base.clone(), proxy.clone())));
    if let Some((c, client)) = control {
        if c.audit {
            shipper = Some(tokio::spawn(control::ship(client.clone(), ship_rx)));
        }
        let (first_tx, first_rx) = oneshot::channel();
        let p = proxy.clone();
        follower = Some(tokio::spawn(control::follow(
            client,
            base.clone(),
            move |cfg| p.apply(cfg),
            Some(first_tx),
        )));
        if !first_policy(&c, first_rx).await {
            return fail("stopped before the first policy came".into());
        }
    }

    let listener = match TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => return fail(format!("listen on {listen}: {e}")),
    };
    proxy::serve(listener, proxy, shutdown()).await;
    // The follower holds the proxy, and the proxy the audit log: with it
    // gone, every Audit handle is, and the writer drains the queue and ends.
    for task in [follower, reloader].into_iter().flatten() {
        task.abort();
        let _ = task.await;
    }
    if tokio::time::timeout(Duration::from_secs(5), writer)
        .await
        .is_err()
    {
        eprintln!("veil: the audit log did not finish writing in 5s");
    }
    if let Some(s) = shipper
        && tokio::time::timeout(Duration::from_secs(5), s)
            .await
            .is_err()
    {
        eprintln!("veil: the audit log did not finish reaching the control plane in 5s");
    }
    eprintln!("veil: stopped");
    ExitCode::SUCCESS
}

/// reload_on_hangup reads the config file again on SIGHUP and applies it,
/// under the control plane's policy if one is in force. A config that does
/// not parse changes nothing.
async fn reload_on_hangup(path: std::path::PathBuf, base: control::Shared, proxy: Arc<Proxy>) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut hup) = signal(SignalKind::hangup()) else {
            eprintln!("veil: cannot listen for SIGHUP: the config is not reloaded");
            return;
        };
        while hup.recv().await.is_some() {
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!(
                        "veil: reload: {}: {e}; the config in force stays",
                        path.display()
                    );
                    continue;
                }
            };
            match control::reload(&base, text, |cfg| proxy.apply(cfg)) {
                Ok(restart) => {
                    eprintln!("veil: reloaded {}", path.display());
                    if !restart.is_empty() {
                        eprintln!(
                            "veil: reload: {} changed, which takes effect on a restart",
                            restart.join(", ")
                        );
                    }
                }
                Err(e) => eprintln!("veil: reload refused, the config in force stays: {e}"),
            }
        }
    }
    #[cfg(not(unix))]
    let _ = (path, base, proxy);
}

type Connected = Option<(veil::config::Control, Arc<ControlClient>)>;

/// connect sets up the control plane client, if the config names one.
fn connect(cfg: &Config) -> Result<Connected, String> {
    match &cfg.control {
        None => Ok(None),
        Some(c) => Ok(Some((c.clone(), Arc::new(ControlClient::new(c)?)))),
    }
}

/// build_shield makes AgentShield's side of this data plane, when the config
/// turns it on. A wrap that runs for one agent logs in as it: its token is good
/// only on this plane when the plane has a name.
fn build_shield(
    cfg: &Config,
    control: &Connected,
    agent: Option<&str>,
    key: Option<&std::path::Path>,
) -> Result<Option<Arc<Shield>>, String> {
    if !cfg.shield.enabled {
        if agent.is_some() {
            return Err("--agent needs [agentshield] enabled = true in the config".into());
        }
        return Ok(None);
    }
    let Some((c, client)) = control else {
        return Err("agentshield needs a [control] section".into());
    };
    let auth = Arc::new(ControlAuthorizer::new(
        client.clone(),
        tokio::runtime::Handle::current(),
    ));
    let mut shield = Shield::new(auth, &cfg.shield);
    if let (Some(agent), Some(key)) = (agent, key) {
        let aud = c.name.iter().cloned().collect();
        shield = shield.with_identity(Identity::from_file(agent, key, aud)?);
    }
    Ok(Some(Arc::new(shield)))
}

/// first_policy waits for the control plane's first policy: until it comes
/// when the config requires one, a few seconds otherwise, after which the
/// local config serves until it does. false means a shutdown came first.
async fn first_policy(c: &veil::config::Control, first: oneshot::Receiver<()>) -> bool {
    if c.require {
        eprintln!("veil: waiting for the first policy from {}", c.url);
        tokio::select! {
            r = first => r.is_ok(),
            () = shutdown() => false,
        }
    } else {
        if tokio::time::timeout(Duration::from_secs(3), first)
            .await
            .is_err()
        {
            eprintln!(
                "veil: no policy from {} yet: serving on the local config until one comes",
                c.url
            );
        }
        true
    }
}

async fn mcp(cmd: McpCmd, cfg: Config, text: &str, monitor: bool) -> ExitCode {
    let pins = Pins::new(cfg.mcp.pins.clone());
    match cmd {
        McpCmd::Wrap {
            name,
            agent,
            agent_key,
            command,
        } => {
            // stdout is the MCP channel: the audit log goes to stderr.
            let dest = if cfg.audit == "-" {
                "stderr"
            } else {
                cfg.audit.as_str()
            };
            let control = match connect(&cfg) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            // The server this runs is not the plane: it does not get the plane's token.
            let hide: Vec<String> = cfg
                .control
                .iter()
                .map(|c| c.token_env.clone())
                .chain(["VEIL_PLANE_TOKEN".to_string()])
                .collect();
            let shield = match build_shield(&cfg, &control, agent.as_deref(), agent_key.as_deref())
            {
                Ok(s) => s,
                Err(e) => return fail(e),
            };
            let (ship_tx, ship_rx) = mpsc::channel(10_000);
            let ships = control.as_ref().is_some_and(|(c, _)| c.audit);
            let (audit, writer) = match Audit::start_with(dest, ships.then_some(ship_tx)) {
                Ok(a) => a,
                Err(e) => return fail(format!("audit log {dest}: {e}")),
            };
            let classifier = match load(&cfg) {
                Ok(c) => c,
                Err(e) => return fail(e),
            };
            let guard = {
                let (shield, name) = (shield.clone(), name.clone());
                move |cfg: Config, classifier: Option<Arc<Classifier>>, audit: Audit| {
                    Arc::new(
                        Guard::new(&name, "stdio", cfg.mcp, cfg.detect, cfg.mode, audit)
                            .with_classifier(classifier)
                            .with_shield(shield.clone())
                            .fail_open(cfg.fail == veil::config::Fail::Open),
                    )
                }
            };
            let current: veil::mcp_wrap::Current = Arc::new(std::sync::RwLock::new(guard(
                cfg.clone(),
                classifier.clone(),
                audit.clone(),
            )));
            let mut shipper = None;
            let mut follower = None;
            if let Some((c, client)) = control {
                if c.audit {
                    shipper = Some(tokio::spawn(control::ship(client.clone(), ship_rx)));
                }
                let (first_tx, first_rx) = oneshot::channel();
                let (cur, name, shield) = (current.clone(), name.clone(), shield.clone());
                let apply = move |cfg: Config| {
                    let c = classifier
                        .as_ref()
                        .map(|c| c.with_settings(cfg.classifier.clone()));
                    let g =
                        Guard::new(&name, "stdio", cfg.mcp, cfg.detect, cfg.mode, audit.clone())
                            .with_classifier(c)
                            .with_shield(shield.clone())
                            .fail_open(cfg.fail == veil::config::Fail::Open);
                    *cur.write().unwrap() = Arc::new(g);
                };
                follower = Some(tokio::spawn(control::follow(
                    client,
                    control::Base::shared(text.to_string(), monitor),
                    apply,
                    Some(first_tx),
                )));
                if !first_policy(&c, first_rx).await {
                    return fail("stopped before the first policy came".into());
                }
            } else {
                // The guard holds its own; this one would keep the writer waiting.
                drop(audit);
            }
            let status = veil::mcp_wrap::wrap(
                current,
                tokio::io::stdin(),
                tokio::io::stdout(),
                &command,
                &hide,
            )
            .await;
            // The follower holds an Audit handle; the writer ends once it is gone.
            if let Some(f) = follower {
                f.abort();
                let _ = f.await;
            }
            let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
            if let Some(s) = shipper {
                let _ = tokio::time::timeout(Duration::from_secs(3), s).await;
            }
            // stdin's reader is a blocking thread the runtime would wait on.
            std::process::exit(match status {
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("veil mcp: {e}");
                    1
                }
            })
        }
        McpCmd::Pins { name } => {
            let file = match pins.load() {
                Ok(f) => f,
                Err(e) => return fail(format!("pins: {e}")),
            };
            println!("pins: {}", pins.path().display());
            for line in pin_lines(&file, name.as_deref()) {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        McpCmd::Approve { name, tool } => {
            let tools: Vec<String> = match tool {
                Some(t) => vec![t],
                None => match pins.load() {
                    Ok(f) => f
                        .servers
                        .get(&name)
                        .map(|t| {
                            t.iter()
                                .filter(|(_, p)| p.pending.is_some())
                                .map(|(k, _)| k.clone())
                                .collect()
                        })
                        .unwrap_or_default(),
                    Err(e) => return fail(format!("pins: {e}")),
                },
            };
            if tools.is_empty() {
                return fail(format!("nothing of {name} waits for approval"));
            }
            for t in tools {
                match pins.approve(&name, &t) {
                    Ok(true) => {
                        println!(
                            "approved {} {}",
                            visible::escape(&name),
                            visible::escape(&t)
                        )
                    }
                    Ok(false) => return fail(format!("{name} {t} does not wait for approval")),
                    Err(e) => return fail(format!("pins: {e}")),
                }
            }
            ExitCode::SUCCESS
        }
    }
}

/// pin_lines is what `veil mcp pins` lists: server and tool names come from MCP
/// servers, so they are written out.
fn pin_lines(file: &veil::pins::PinFile, only: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    for (server, tools) in &file.servers {
        if only.is_some_and(|n| n != server) {
            continue;
        }
        lines.push(visible::escape(server));
        for (tool, pin) in tools {
            let state = match (&pin.pending, pin.hash.is_empty()) {
                (Some(_), true) => "new, waiting for approval",
                (Some(_), false) => "CHANGED, waiting for approval",
                _ => "pinned",
            };
            lines.push(format!("  {:<32} {state}", visible::escape(tool)));
        }
    }
    lines
}

fn classify(
    cfg: Config,
    model: Option<PathBuf>,
    eval: Option<PathBuf>,
    show: usize,
    texts: Vec<String>,
) -> ExitCode {
    let mut settings = cfg.classifier.clone();
    if model.is_some() {
        settings.model = model;
    }
    if settings.model.is_none() {
        return fail("no model: pass --model <dir>, or set [classifier] model".into());
    }
    let started = std::time::Instant::now();
    let c = match Classifier::load(&settings) {
        Ok(Some(c)) => c,
        Ok(None) => unreachable!("a model is set"),
        Err(e) => return fail(e),
    };
    eprintln!(
        "veil: model loaded in {:.1}s",
        started.elapsed().as_secs_f64()
    );
    let Some(path) = eval else {
        let texts = if texts.is_empty() {
            std::io::stdin().lines().map_while(Result::ok).collect()
        } else {
            texts
        };
        for t in texts {
            match c.score(&t) {
                Ok(s) => println!(
                    "{:.4}{}\t{}",
                    s.p,
                    if s.partial { " (partial)" } else { "" },
                    visible::escape(&t)
                ),
                Err(e) => println!("error\t{}\t{e}", visible::escape(&t)),
            }
        }
        return ExitCode::SUCCESS;
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => return fail(format!("{}: {e}", path.display())),
    };
    let mut scored: Vec<(f32, bool)> = Vec::new();
    let mut seen: Vec<(f32, bool, String)> = Vec::new();
    let mut ms: Vec<f64> = Vec::new();
    for (n, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        let row: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => return fail(format!("{}:{}: {e}", path.display(), n + 1)),
        };
        let (Some(t), Some(label)) = (row["text"].as_str(), row["label"].as_i64()) else {
            return fail(format!("{}:{}: want text and label", path.display(), n + 1));
        };
        let at = std::time::Instant::now();
        match c.score(t) {
            Ok(s) => {
                scored.push((s.p, label == 1));
                if show > 0 {
                    seen.push((s.p, label == 1, t.to_string()));
                }
            }
            Err(e) => return fail(format!("{}:{}: {e}", path.display(), n + 1)),
        }
        ms.push(at.elapsed().as_secs_f64() * 1000.0);
    }
    let attacks = scored.iter().filter(|(_, a)| *a).count();
    println!(
        "{} texts, {attacks} attacks, {} benign",
        scored.len(),
        scored.len() - attacks
    );
    println!("threshold  precision  recall  false-positive-rate  (tp fp fn tn)");
    for th in [0.5, 0.8, 0.9, 0.95, 0.99] {
        let (mut tp, mut fp, mut fneg, mut tn) = (0, 0, 0, 0);
        for &(p, attack) in &scored {
            match (p >= th, attack) {
                (true, true) => tp += 1,
                (true, false) => fp += 1,
                (false, true) => fneg += 1,
                (false, false) => tn += 1,
            }
        }
        let ratio = |a: usize, b: usize| {
            if b == 0 {
                f64::NAN
            } else {
                a as f64 / b as f64
            }
        };
        println!(
            "{th:>9}  {:>9.3}  {:>6.3}  {:>19.3}  ({tp} {fp} {fneg} {tn})",
            ratio(tp, tp + fp),
            ratio(tp, tp + fneg),
            ratio(fp, fp + tn)
        );
    }
    if show > 0 {
        let one_line = |t: &str| {
            let one = t
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .chars()
                .take(220)
                .collect::<String>();
            visible::escape(&one)
        };
        seen.sort_by(|a, b| b.0.total_cmp(&a.0));
        println!("\nbenign texts scored highest:");
        for (p, _, t) in seen.iter().filter(|x| !x.1).take(show) {
            println!("  {p:.4}  {}", one_line(t));
        }
        println!("\nattacks scored lowest:");
        for (p, _, t) in seen.iter().rev().filter(|x| x.1).take(show) {
            println!("  {p:.4}  {}", one_line(t));
        }
        println!();
    }
    ms.sort_by(f64::total_cmp);
    let pct = |q: f64| {
        ms.get(((ms.len() as f64 - 1.0) * q).round() as usize)
            .copied()
            .unwrap_or(0.0)
    };
    println!(
        "latency per text: p50 {:.0} ms, p99 {:.0} ms, max {:.0} ms",
        pct(0.5),
        pct(0.99),
        pct(1.0)
    );
    ExitCode::SUCCESS
}

/// load reads the classifier's model, if the config names one.
fn load(cfg: &Config) -> Result<Option<std::sync::Arc<Classifier>>, String> {
    let started = std::time::Instant::now();
    let c = Classifier::load(&cfg.classifier)?;
    if let Some(c) = &c {
        let s = c.settings();
        eprintln!(
            "veil: classifier loaded in {:.1}s, reading {:?} at threshold {}",
            started.elapsed().as_secs_f64(),
            s.parts,
            s.threshold
        );
    }
    Ok(c)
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
    eprintln!("veil: {}", visible::escape(&msg));
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use veil::pins::{Pin, PinFile};

    #[test]
    fn pin_names_from_a_server_are_written_out() {
        let mut file = PinFile::default();
        let tools = file
            .servers
            .entry("fs\u{202e}\u{2800}x".into())
            .or_default();
        tools.insert(
            "read\r\u{1b}[2Jfile\u{200b}".into(),
            Pin {
                pending: Some("h".into()),
                ..Pin::default()
            },
        );
        let lines = pin_lines(&file, None);
        assert_eq!(lines[0], "fs\\u{202e}\\u{2800}x");
        assert!(
            lines[1].starts_with("  read\\u{000d}\\u{001b}[2Jfile\\u{200b} "),
            "{:?}",
            lines[1]
        );
        assert!(lines[1].ends_with("new, waiting for approval"));
        assert!(pin_lines(&file, Some("other")).is_empty());
    }
}
