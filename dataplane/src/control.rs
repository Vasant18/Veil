//! The data plane's side of the control plane.
//!
//! follow waits for the control plane's active policy, lays it over the
//! local config, and hands the result on to be applied, then says whether it
//! took. A policy that does not apply is reported as refused, and the one in
//! force stays. While the control plane cannot be reached, the plane keeps
//! running on what it has.
//!
//! ship sends the audit log on, in batches. It never holds traffic up: past
//! its backlog, the oldest lines are dropped and counted.

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, StatusCode, Uri};
use serde::Deserialize;
use tokio::sync::{mpsc, oneshot};

use crate::config::{Config, Control, Mode};
use crate::proxy::{Upstream, upstream_client};

/// How long the control plane may hold a request for the next policy.
const WAIT: u64 = 25;
/// The most a policy answer may be.
const MAX_ANSWER: usize = 2 << 20;
/// Lines held for the control plane while it cannot be reached.
const BACKLOG: usize = 20_000;
const BATCH: usize = 500;

pub struct ControlClient {
    base: String,
    name: Option<String>,
    token: String,
    client: Upstream,
}

/// Pushed is a policy as the control plane sends it.
#[derive(Debug, Deserialize)]
pub struct Pushed {
    pub version: u64,
    pub hash: String,
    pub body: String,
}

impl ControlClient {
    pub fn new(c: &Control) -> Result<ControlClient, String> {
        let token = std::env::var(&c.token_env).unwrap_or_default();
        if token.trim().is_empty() {
            return Err(format!(
                "control: set {} to this data plane's token",
                c.token_env
            ));
        }
        Ok(ControlClient {
            base: c.url.to_string().trim_end_matches('/').to_string(),
            name: c.name.clone(),
            token,
            client: upstream_client(),
        })
    }

    fn query(&self, extra: &str) -> String {
        match &self.name {
            Some(n) => format!("?name={}&{extra}", url_escape(n)),
            None => format!("?{extra}"),
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<(StatusCode, Bytes), String> {
        let uri: Uri = format!("{}{path}", self.base)
            .parse()
            .map_err(|e| format!("{e}"))?;
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {}", self.token))
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| e.to_string())?;
        let call = async {
            let resp = self
                .client
                .request(req)
                .await
                .map_err(|e| format!("cannot reach the control plane: {e}"))?;
            let status = resp.status();
            let body = Limited::new(resp.into_body(), MAX_ANSWER)
                .collect()
                .await
                .map_err(|e| format!("the control plane's answer: {e}"))?
                .to_bytes();
            Ok((status, body))
        };
        tokio::time::timeout(timeout, call)
            .await
            .map_err(|_| "the control plane did not answer in time".to_string())?
    }

    /// policy waits for the active policy, once its version is not after.
    /// None means it did not change while waiting.
    pub async fn policy(&self, after: u64) -> Result<Option<Pushed>, String> {
        let path = format!(
            "/v1/plane/policy{}",
            self.query(&format!("after={after}&wait={WAIT}"))
        );
        let (status, body) = self
            .call(
                Method::GET,
                &path,
                Vec::new(),
                Duration::from_secs(WAIT + 15),
            )
            .await?;
        match status {
            StatusCode::NOT_MODIFIED => Ok(None),
            StatusCode::OK => serde_json::from_slice(&body)
                .map(Some)
                .map_err(|e| format!("the control plane sent a policy VEIL cannot read: {e}")),
            s => Err(refusal(s, &body)),
        }
    }

    pub async fn status(&self, version: u64, error: Option<&str>) -> Result<(), String> {
        let body = serde_json::json!({"name": self.name, "version": version, "ok": error.is_none(), "error": error.unwrap_or("")});
        let (status, body) = self
            .call(
                Method::POST,
                "/v1/plane/status",
                body.to_string().into_bytes(),
                Duration::from_secs(15),
            )
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(refusal(status, &body))
        }
    }

    pub async fn send_audit(&self, lines: &VecDeque<Vec<u8>>) -> Result<(), String> {
        let mut body = Vec::new();
        for l in lines {
            body.extend_from_slice(l);
            body.push(b'\n');
        }
        let path = format!("/v1/plane/audit{}", self.query(""));
        let (status, body) = self
            .call(Method::POST, &path, body, Duration::from_secs(30))
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(refusal(status, &body))
        }
    }
}

fn refusal(status: StatusCode, body: &[u8]) -> String {
    let msg = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_string))
        .unwrap_or_else(|| String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned());
    format!("the control plane said {status}: {msg}")
}

fn url_escape(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// follow applies every policy the control plane makes active, laid over
/// local (the config file's text), for as long as it runs. With monitor set,
/// every policy is applied in monitor mode, whatever it says. first is sent
/// once the first policy is in force.
pub async fn follow(
    client: std::sync::Arc<ControlClient>,
    local: String,
    monitor: bool,
    apply: impl Fn(Config) + Send + 'static,
    mut first: Option<oneshot::Sender<()>>,
) {
    let mut after = 0;
    let mut backoff = Duration::from_secs(1);
    let mut last_error = String::new();
    loop {
        let asked = std::time::Instant::now();
        let pushed = match client.policy(after).await {
            Ok(Some(p)) => p,
            Ok(None) => {
                // A control plane that answers "no change" at once would
                // have this ask without pause.
                if asked.elapsed() < Duration::from_secs(1) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                continue;
            }
            Err(e) => {
                if e != last_error {
                    eprintln!("veil: control: {e}; retrying, and running on the policy in force");
                    last_error = e;
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        backoff = Duration::from_secs(1);
        last_error.clear();
        after = pushed.version;
        let result = Config::with_policy(&local, &pushed.body).map(|mut cfg| {
            if monitor {
                cfg.mode = Mode::Monitor;
            }
            cfg
        });
        let error = match result {
            Ok(cfg) => {
                apply(cfg);
                eprintln!(
                    "veil: control: policy {} ({}) is in force",
                    pushed.version, pushed.hash
                );
                if let Some(f) = first.take() {
                    let _ = f.send(());
                }
                None
            }
            Err(e) => {
                eprintln!(
                    "veil: control: refused policy {} ({}): {e}; the one in force stays",
                    pushed.version, pushed.hash
                );
                Some(e)
            }
        };
        if let Err(e) = client.status(pushed.version, error.as_deref()).await {
            eprintln!(
                "veil: control: could not report policy {}: {e}",
                pushed.version
            );
        }
    }
}

/// ship sends audit lines on until lines closes, in batches, holding up to
/// BACKLOG while the control plane cannot be reached.
pub async fn ship(client: std::sync::Arc<ControlClient>, mut lines: mpsc::Receiver<Vec<u8>>) {
    let mut held: VecDeque<Vec<u8>> = VecDeque::new();
    let mut dropped: u64 = 0;
    let mut backoff = Duration::from_secs(1);
    let mut open = true;
    while open || !held.is_empty() {
        if held.is_empty() {
            match lines.recv().await {
                Some(l) => held.push_back(l),
                None => break,
            }
        }
        // A short wait, so lines that come together go together.
        let gather = tokio::time::sleep(Duration::from_millis(500));
        tokio::pin!(gather);
        while open && held.len() < BATCH {
            tokio::select! {
                l = lines.recv() => match l {
                    Some(l) => held.push_back(l),
                    None => open = false,
                },
                () = &mut gather => break,
            }
        }
        while held.len() > BACKLOG {
            held.pop_front();
            dropped += 1;
        }
        let batch: VecDeque<Vec<u8>> = held.iter().take(BATCH).cloned().collect();
        match client.send_audit(&batch).await {
            Ok(()) => {
                held.drain(..batch.len());
                backoff = Duration::from_secs(1);
                if dropped > 0 {
                    eprintln!(
                        "veil: control: {dropped} audit lines were dropped while the control plane could not be reached"
                    );
                    dropped = 0;
                }
            }
            Err(e) => {
                if !open {
                    eprintln!(
                        "veil: control: {} audit lines not sent at exit: {e}",
                        held.len()
                    );
                    return;
                }
                eprintln!("veil: control: audit: {e}; holding {} lines", held.len());
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}
