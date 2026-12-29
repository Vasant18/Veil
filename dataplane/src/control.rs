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
use crate::shield::{Answer, Approval, Failure, Login};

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

    /// authorize asks the control plane whether an agent may make one tool
    /// call. token is the agent's, when it has one. A control plane that cannot
    /// be reached, or fails on its own, is Unreachable; one that answers with a
    /// refusal is Refused, and so is an answer that cannot be read.
    pub async fn authorize(
        &self,
        server: &str,
        tool: &str,
        args: &serde_json::Value,
        token: Option<&str>,
    ) -> Result<Answer, Failure> {
        let body = serde_json::json!({
            "server": server, "tool": tool, "args": args, "token": token.unwrap_or(""),
        });
        let (status, body) = self
            .call(
                Method::POST,
                "/v1/plane/authorize",
                body.to_string().into_bytes(),
                Duration::from_secs(10),
            )
            .await
            .map_err(Failure::Unreachable)?;
        match status {
            StatusCode::OK => serde_json::from_slice(&body).map_err(|e| {
                Failure::Refused(format!(
                    "the control plane's answer about a call is not one VEIL can read: {e}"
                ))
            }),
            // The control plane read the call and would not take it: too large,
            // or a name that is too long. That is an answer, a refusal, and not
            // the control plane being out of reach: a plane that fails open must
            // not let such a call through.
            StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE => Ok(Answer {
                decision: "deny".into(),
                step: "bad-request".into(),
                rule: None,
                reason: refusal(status, &body),
                agent: None,
                approval: None,
            }),
            s => Err(failure(s, &body)),
        }
    }

    /// approval waits for the people asked to approve a call, up to `wait`
    /// seconds, and reports what they have said.
    pub async fn approval(&self, id: &str, wait: u64) -> Result<Approval, Failure> {
        // A request's id is hex; nothing else belongs in the path.
        if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Failure::Refused(
                "the control plane named a request in a way VEIL will not follow".into(),
            ));
        }
        let (status, body) = self
            .call(
                Method::GET,
                &format!("/v1/plane/approvals/{id}?wait={wait}"),
                Vec::new(),
                Duration::from_secs(wait + 15),
            )
            .await
            .map_err(Failure::Unreachable)?;
        match status {
            StatusCode::OK => serde_json::from_slice(&body).map_err(|e| {
                Failure::Refused(format!(
                    "the control plane's answer about an approval is not one VEIL can read: {e}"
                ))
            }),
            s => Err(failure(s, &body)),
        }
    }

    /// login trades a signed login request for a token.
    pub async fn login(&self, body: Vec<u8>) -> Result<Login, Failure> {
        let (status, body) = self
            .call(
                Method::POST,
                "/v1/agent/token",
                body,
                Duration::from_secs(10),
            )
            .await
            .map_err(Failure::Unreachable)?;
        match status {
            StatusCode::OK => serde_json::from_slice(&body).map_err(|e| {
                Failure::Refused(format!(
                    "the control plane's login answer is not one VEIL can read: {e}"
                ))
            }),
            s => Err(failure(s, &body)),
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

/// failure sorts a status that is not a success: a server's own failure means
/// nothing was decided, anything else is the control plane saying no.
fn failure(status: StatusCode, body: &[u8]) -> Failure {
    let why = refusal(status, body);
    if status.is_server_error() {
        Failure::Unreachable(why)
    } else {
        Failure::Refused(why)
    }
}

fn refusal(status: StatusCode, body: &[u8]) -> String {
    let msg = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_string))
        .unwrap_or_else(|| String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned());
    format!(
        "the control plane said {status}: {}",
        crate::visible::escape(&msg)
    )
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

/// Base is what each policy is laid over, and what a reload replaces: the
/// config file's text, and the policy last applied.
pub struct Base {
    pub text: String,
    pub policy: Option<String>,
    /// --monitor on the command line: every config runs in monitor mode.
    pub monitor: bool,
}

pub type Shared = std::sync::Arc<std::sync::Mutex<Base>>;

impl Base {
    pub fn shared(text: String, monitor: bool) -> Shared {
        std::sync::Arc::new(std::sync::Mutex::new(Base {
            text,
            policy: None,
            monitor,
        }))
    }

    /// with is the config with policy (or none) laid over the file's text.
    fn with(&self, policy: Option<&str>) -> Result<Config, String> {
        let mut cfg = match policy {
            Some(p) => Config::with_policy(&self.text, p)?,
            None => Config::parse(&self.text)?,
        };
        if self.monitor {
            cfg.mode = Mode::Monitor;
        }
        Ok(cfg)
    }
}

/// reload takes the config file's new text and applies it, under the
/// policy in force. It returns what changed that needs a restart to take
/// effect; a config that does not parse, alone or under the policy, changes
/// nothing.
pub fn reload(
    base: &Shared,
    text: String,
    apply: impl Fn(Config),
) -> Result<Vec<&'static str>, String> {
    let new_local = Config::parse(&text).map_err(|e| format!("config: {e}"))?;
    let mut b = base.lock().unwrap();
    let old_local = Config::parse(&b.text).ok();
    let old_text = std::mem::replace(&mut b.text, text);
    let policy = b.policy.clone();
    match b.with(policy.as_deref()) {
        Ok(cfg) => apply(cfg),
        Err(e) => {
            b.text = old_text;
            return Err(e);
        }
    }
    Ok(old_local.map_or_else(Vec::new, |old| needs_restart(&old, &new_local)))
}

/// needs_restart names what a running VEIL takes only at start.
fn needs_restart(old: &Config, new: &Config) -> Vec<&'static str> {
    let control = |c: &Config| {
        c.control.as_ref().map(|c| {
            (
                c.url.to_string(),
                c.name.clone(),
                c.token_env.clone(),
                c.audit,
                c.require,
            )
        })
    };
    let mut out = Vec::new();
    if old.listen != new.listen {
        out.push("listen");
    }
    if old.audit != new.audit {
        out.push("audit");
    }
    if control(old) != control(new) {
        out.push("control");
    }
    if old.classifier.model != new.classifier.model
        || old.classifier.threads != new.classifier.threads
    {
        out.push("classifier.model and classifier.threads");
    }
    out
}

/// follow applies every policy the control plane makes active, laid over
/// the base, for as long as it runs. first is sent once the first policy is
/// in force.
pub async fn follow(
    client: std::sync::Arc<ControlClient>,
    base: Shared,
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
        // Built and applied under the lock, so a reload of the config file
        // in between cannot have its newer config replaced by this older one.
        let result = {
            let mut b = base.lock().unwrap();
            let r = b.with(Some(&pushed.body));
            if let Ok(cfg) = r {
                apply(cfg);
                b.policy = Some(pushed.body.clone());
                Ok(())
            } else {
                r.map(|_| ())
            }
        };
        let error = match result {
            Ok(()) => {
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
                    "veil: control: refused policy {} ({}): {}; the one in force stays",
                    pushed.version,
                    pushed.hash,
                    crate::visible::escape(&e)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_control_plane_says_is_written_out() {
        let json =
            serde_json::json!({"error": "bad \u{2800}policy\r\u{202e}\u{1b}[2J"}).to_string();
        let msg = refusal(StatusCode::BAD_REQUEST, json.as_bytes());
        assert_eq!(
            msg,
            "the control plane said 400 Bad Request: bad \\u{2800}policy\\u{000d}\\u{202e}\\u{001b}[2J"
        );
        let plain = refusal(StatusCode::BAD_GATEWAY, "x\u{85}y".as_bytes());
        assert!(plain.ends_with("x\\u{0085}y"), "{plain}");
    }
}
