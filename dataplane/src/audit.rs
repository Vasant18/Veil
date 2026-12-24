//! The audit log: one JSON line per model call, written off the request path.
//!
//! A record says what was asked, by which route and format, what VEIL found
//! and did, and what came back. It never holds a secret: findings are kinds,
//! places and counts, and the logged path leaves out the query string,
//! where keys are sometimes passed.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::answer::Summary;
use crate::config::Mode;
use crate::inspect::{Format, Found};

/// Records waiting to be written. Past this the newest are dropped and
/// counted, so a slow disk can never slow the traffic down.
const QUEUE: usize = 4096;

/// What VEIL did with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Forwarded with nothing found.
    Forwarded,
    /// Forwarded with the findings redacted.
    Redacted,
    /// Monitor mode: forwarded unchanged, though enforce would have redacted.
    WouldRedact,
    /// Not forwarded: VEIL could not check it, or no route matched.
    Refused,
    /// Monitor mode: forwarded unchanged, though enforce would have refused.
    WouldRefuse,
    /// Not forwarded: the key is over a limit.
    Limited,
    /// Monitor mode: forwarded, though the key is over a limit.
    WouldLimit,
    /// Forwarded without being checked: VEIL could not check it, and fail
    /// is set to open.
    Unchecked,
}

#[derive(Clone, Debug, Serialize)]
pub struct Record {
    pub ts_ms: u64,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<Format>,
    pub method: String,
    pub path: String,
    pub mode: Mode,
    /// The fingerprint of the API key the request carried, or "none".
    pub key: String,
    pub action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub stream: bool,
    #[serde(skip_serializing_if = "is_zero")]
    pub tools_offered: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Found>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answer: Option<Summary>,
    /// Time until the upstream's response headers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream_ms: Option<u64>,
    /// Time until the answer ended, or the agent left.
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Records dropped so far because the queue was full.
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub audit_dropped: u64,
}

impl Record {
    /// scrub redacts every free-text field before the record is written.
    /// The path, the model name, an upstream error message or a tool name
    /// can all carry a secret, put there by a client or echoed by an API.
    fn scrub(&mut self) {
        let clean = |s: &mut String| *s = crate::detect::scrub(s);
        clean(&mut self.path);
        self.model.as_mut().map(clean);
        self.note.as_mut().map(clean);
        if let Some(a) = self.answer.as_mut() {
            a.scrub(clean);
        }
    }
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

/// What VEIL did with an MCP message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAction {
    Forwarded,
    Redacted,
    WouldRedact,
    /// A tool call a rule denied: the server never saw it.
    Blocked,
    WouldBlock,
    /// Tools held back from the agent: changed since pinned, or not approved.
    HeldBack,
    WouldHoldBack,
    /// A message VEIL could not read, not passed on.
    Dropped,
    /// VEIL could not do its check (the pins file failed, say).
    Failed,
    /// VEIL could not do its check, and let it through: fail is open.
    Unchecked,
    /// A tool call the control plane's authorization refused (AgentShield):
    /// the server never saw it.
    ShieldDenied,
    WouldShieldDeny,
    /// A tool call held for a person who did not approve it.
    ShieldHeld,
    WouldShieldHold,
}

/// McpRecord is one line of the audit log for an MCP message.
#[derive(Clone, Debug, Serialize)]
pub struct McpRecord {
    pub kind: &'static str,
    pub ts_ms: u64,
    pub id: String,
    pub server: String,
    pub transport: &'static str,
    pub direction: &'static str,
    pub method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub mode: Mode,
    pub action: McpAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules_noted: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Found>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub pinned: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub held_back: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The agent the control plane says made the call (AgentShield), the
    /// answer it gave, the step or rule that gave it, and the approval request
    /// when a person was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<String>,
    /// A tool call's arguments, when [mcp] record_args is set: redacted
    /// by every detector as the record is written.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub audit_dropped: u64,
}

/// The most of a call's arguments recorded, as JSON.
const MAX_ARGS: usize = 4096;

/// scrub_value redacts every finding in v, in document order with one
/// scanner, so a private key split over several strings is still caught.
/// Numbers are read as text: a card number can come as a JSON number.
fn scrub_value(v: &mut serde_json::Value, scanner: &mut crate::detect::Scanner) {
    use serde_json::Value;
    match v {
        Value::String(s) => {
            if let Some(clean) = scanner.next(s).0 {
                *s = clean;
            }
        }
        Value::Number(n) => {
            if let Some(clean) = scanner.next(&n.to_string()).0 {
                *v = Value::String(clean);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|x| scrub_value(x, scanner)),
        Value::Object(map) => {
            for (k, mut x) in std::mem::take(map) {
                let k = scanner.next(&k).0.unwrap_or(k);
                scrub_value(&mut x, scanner);
                map.insert(k, x);
            }
        }
        _ => {}
    }
}

impl McpRecord {
    pub fn new(
        server: &str,
        transport: &'static str,
        direction: &'static str,
        method: &str,
        mode: Mode,
    ) -> Self {
        McpRecord {
            kind: "mcp",
            ts_ms: now_ms(),
            id: uuid::Uuid::now_v7().to_string(),
            server: server.to_string(),
            transport,
            direction,
            method: method.to_string(),
            tool: None,
            mode,
            action: McpAction::Forwarded,
            rule: None,
            rules_noted: Vec::new(),
            findings: Vec::new(),
            pinned: Vec::new(),
            held_back: Vec::new(),
            note: None,
            agent: None,
            decision: None,
            decided_by: None,
            approval: None,
            args: None,
            audit_dropped: 0,
        }
    }

    fn scrub(&mut self) {
        let clean = |s: &mut String| *s = crate::detect::scrub(s);
        clean(&mut self.method);
        self.tool.as_mut().map(clean);
        self.note.as_mut().map(clean);
        self.rules_noted.iter_mut().for_each(clean);
        self.pinned.iter_mut().for_each(clean);
        self.held_back.iter_mut().for_each(clean);
        if let Some(a) = self.args.as_mut() {
            scrub_value(
                a,
                &mut crate::detect::Scanner::new(crate::detect::Policy::ALL),
            );
            if a.to_string().len() > MAX_ARGS {
                *a = serde_json::json!({"_veil": format!("arguments over {MAX_ARGS} bytes are not recorded")});
            }
        }
    }
}

/// A line of the audit log.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Line {
    Http(Box<Record>),
    Mcp(Box<McpRecord>),
}

/// Audit hands records to the writer. Cloning it is cheap.
#[derive(Clone)]
pub struct Audit {
    tx: mpsc::Sender<Line>,
    dropped: Arc<AtomicU64>,
}

impl Audit {
    /// start opens the destination ("-" for stdout, a path to append to)
    /// and returns the handle and the writer task, which ends once every
    /// Audit is dropped and the queue is written out.
    pub fn start(dest: &str) -> std::io::Result<(Audit, JoinHandle<()>)> {
        Audit::start_with(dest, None)
    }

    /// start_with is start, with every line also handed to ship, as written:
    /// for the control plane. A full ship queue drops the line there, never
    /// here.
    pub fn start_with(
        dest: &str,
        ship: Option<mpsc::Sender<Vec<u8>>>,
    ) -> std::io::Result<(Audit, JoinHandle<()>)> {
        let out: Box<dyn Write + Send> = if dest == "-" {
            Box::new(std::io::stdout())
        } else if dest == "stderr" {
            // For `veil mcp wrap`, whose stdout is the MCP channel.
            Box::new(std::io::stderr())
        } else {
            Box::new(
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(dest)?,
            )
        };
        let (tx, rx) = mpsc::channel(QUEUE);
        let task = tokio::task::spawn_blocking(move || write_all(rx, out, ship));
        Ok((
            Audit {
                tx,
                dropped: Arc::new(AtomicU64::new(0)),
            },
            task,
        ))
    }

    pub fn log(&self, mut r: Record) {
        r.scrub();
        r.audit_dropped = self.dropped.load(Ordering::Relaxed);
        self.send(Line::Http(Box::new(r)));
    }

    pub fn log_mcp(&self, mut r: McpRecord) {
        r.scrub();
        r.audit_dropped = self.dropped.load(Ordering::Relaxed);
        self.send(Line::Mcp(Box::new(r)));
    }

    fn send(&self, line: Line) {
        if self.tx.try_send(line).is_err() {
            let n = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_power_of_two() {
                eprintln!("veil: the audit log is falling behind; {n} records dropped so far");
            }
        }
    }
}

fn write_all(
    mut rx: mpsc::Receiver<Line>,
    out: Box<dyn Write + Send>,
    ship: Option<mpsc::Sender<Vec<u8>>>,
) {
    let mut out = std::io::BufWriter::new(out);
    while let Some(r) = rx.blocking_recv() {
        let mut batch = vec![r];
        while let Ok(more) = rx.try_recv() {
            batch.push(more);
        }
        for r in batch {
            let Ok(line) = serde_json::to_vec(&r) else {
                continue;
            };
            let _ = out.write_all(&line);
            let _ = out.write_all(b"\n");
            if let Some(ship) = &ship {
                let _ = ship.try_send(line);
            }
        }
        // Written out whenever the queue runs dry, so the log is current.
        if let Err(e) = out.flush() {
            eprintln!("veil: cannot write the audit log: {e}");
        }
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_arguments_are_scrubbed_and_capped() {
        let key = crate::detect::tests::aws();
        let mut r = McpRecord::new("fs", "stdio", "to_server", "tools/call", Mode::Enforce);
        r.args = Some(
            serde_json::json!({"path": "src/a.rs", "content": format!("key {key}"), key.clone(): 1}),
        );
        r.scrub();
        let text = r.args.as_ref().unwrap().to_string();
        assert!(!text.contains(&key) && text.contains("src/a.rs"), "{text}");
        // A key split over two strings, and a card number sent as a number.
        let pem = [
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA",
            "x7d2kq9Lw0aZ\n-----END RSA PRIVATE KEY-----",
        ];
        r.args = Some(serde_json::json!({"parts": pem, "card": 4111111111111111u64}));
        r.scrub();
        let text = r.args.as_ref().unwrap().to_string();
        assert!(
            !text.contains("x7d2kq9Lw0aZ") && !text.contains("4111111111111111"),
            "{text}"
        );
        r.args = Some(serde_json::json!({"content": "x".repeat(MAX_ARGS)}));
        r.scrub();
        assert!(
            r.args.unwrap()["_veil"]
                .as_str()
                .unwrap()
                .contains("not recorded")
        );
    }

    #[test]
    fn records_are_scrubbed_before_they_are_written() {
        let key = crate::detect::tests::aws();
        let mut r = Record {
            ts_ms: 0,
            id: "id".into(),
            route: None,
            format: None,
            method: "POST".into(),
            path: format!("/v1/{key}/messages"),
            mode: Mode::Enforce,
            key: "none".into(),
            action: Action::Forwarded,
            model: Some(key.clone()),
            stream: false,
            tools_offered: 0,
            findings: Vec::new(),
            status: None,
            answer: Some(Summary {
                error: Some(format!("unknown model {key}")),
                tool_calls: vec![key.clone()],
                ..Default::default()
            }),
            upstream_ms: None,
            duration_ms: 0,
            note: Some(format!("bad {key}")),
            audit_dropped: 0,
        };
        r.scrub();
        let line = serde_json::to_string(&r).unwrap();
        assert!(
            !line.contains(&key) && line.contains("[REDACTED:aws_access_key]"),
            "{line}"
        );
    }
}
