//! AgentShield on the data plane: for each tool call, ask the control plane
//! whether this agent may make it, and act on the answer.
//!
//! The control plane decides; this plane enforces. A call is allowed, denied
//! or held for a person. A held call waits for the people who answer it (the
//! control plane's approval wait only reports what they said); when it is
//! approved the call is decided again, and that second decision, not the wait,
//! is what lets it through. If the control plane cannot be asked, `fail`
//! decides: closed refuses the call, open lets it through and says so.
//!
//! An agent that runs behind `veil mcp wrap` proves who it is with its own key:
//! the wrap logs in, keeps a short-lived token fresh, and sends it with every
//! question. An agent that reaches a `format = "mcp"` route over HTTP brings its
//! own token in the `Veil-Agent-Token` header.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::runtime::Handle;

use crate::config;
use crate::control::ControlClient;

/// What a login request is signed under, so the signature means nothing else.
const LOGIN_DOMAIN: &[u8] = b"veil agent login v1\0";

/// The longest one wait on an approval is asked to hold for.
const WAIT_POLL: u64 = 25;

/// Allowed calls remembered at most.
const CACHE_MAX: usize = 4096;

/// Calls held for a person at once, at most: each one occupies a thread for as
/// long as it waits, so an agent that asks for a flood of approvals must not be
/// able to use them all up.
const MAX_HOLDS: usize = 64;

/// The control plane's answer about one call.
#[derive(Clone, Debug, Deserialize)]
pub struct Answer {
    pub decision: String,
    #[serde(default)]
    pub step: String,
    #[serde(default)]
    pub rule: Option<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub agent: Option<String>,
    #[serde(default)]
    pub approval: Option<String>,
}

/// What the people asked to approve a call have said so far.
#[derive(Clone, Debug, Deserialize)]
pub struct Approval {
    pub status: String,
    #[serde(default)]
    pub note: Option<String>,
}

/// A token from a login.
#[derive(Clone, Debug, Deserialize)]
pub struct Login {
    pub token: String,
    #[serde(default)]
    pub expires_ms: i64,
}

/// Failure is a question to the control plane that got no usable answer, and
/// which of two kinds that is matters: only the first lets `fail = "open"`
/// forward a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The control plane could not be reached, timed out or failed on its own
    /// (a 5xx): nothing was decided.
    Unreachable(String),
    /// The control plane answered, and the answer is a refusal (a 4xx, such as
    /// a plane token it does not know) or is one VEIL cannot read: it has spoken,
    /// and not to allow the call.
    Refused(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Unreachable(m) | Failure::Refused(m) => f.write_str(m),
        }
    }
}

/// Authorizer is the control plane, as the guard asks it. It blocks: the guard
/// is called from a thread that may.
pub trait Authorizer: Send + Sync {
    fn authorize(
        &self,
        server: &str,
        tool: &str,
        args: &Value,
        token: Option<&str>,
    ) -> Result<Answer, Failure>;
    /// approval waits up to `wait` seconds for people to answer a request.
    fn approval(&self, id: &str, wait: u64) -> Result<Approval, Failure>;
    fn login(&self, body: Vec<u8>) -> Result<Login, Failure>;
}

/// ControlAuthorizer asks the real control plane, from a thread the runtime
/// may block.
pub struct ControlAuthorizer {
    client: Arc<ControlClient>,
    handle: Handle,
}

impl ControlAuthorizer {
    pub fn new(client: Arc<ControlClient>, handle: Handle) -> ControlAuthorizer {
        ControlAuthorizer { client, handle }
    }
}

impl Authorizer for ControlAuthorizer {
    fn authorize(
        &self,
        server: &str,
        tool: &str,
        args: &Value,
        token: Option<&str>,
    ) -> Result<Answer, Failure> {
        self.handle
            .block_on(self.client.authorize(server, tool, args, token))
    }

    fn approval(&self, id: &str, wait: u64) -> Result<Approval, Failure> {
        self.handle.block_on(self.client.approval(id, wait))
    }

    fn login(&self, body: Vec<u8>) -> Result<Login, Failure> {
        self.handle.block_on(self.client.login(body))
    }
}

/// What was decided, and by what.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Decided {
    pub agent: Option<String>,
    /// The step of the control plane's decision order that decided, and the
    /// rule when a rule did.
    pub step: String,
    pub rule: Option<String>,
    pub reason: String,
    pub approval: Option<String>,
}

impl Decided {
    /// Who decided it, for the audit: the step, and the rule when there is one.
    pub fn by(&self) -> String {
        match &self.rule {
            Some(r) => format!("{}:{r}", self.step),
            None => self.step.clone(),
        }
    }
}

/// Verdict is what the control plane's answer means for one call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Let it through.
    Allow(Decided),
    /// Refused: the call goes no further.
    Deny(Decided),
    /// Held for a person, who did not approve in time.
    Held(Decided),
    /// The control plane could not be reached, so nothing was decided. This is
    /// the only verdict `fail = "open"` forwards: once the control plane has
    /// answered with anything but an allow, the call is denied or held.
    Unchecked(String),
}

/// Shield asks about calls.
pub struct Shield {
    auth: Arc<dyn Authorizer>,
    wait: Duration,
    cache: Option<Cache>,
    identity: Option<Identity>,
    holds: AtomicUsize,
    max_holds: usize,
}

impl Shield {
    pub fn new(auth: Arc<dyn Authorizer>, settings: &config::Shield) -> Shield {
        Shield {
            auth,
            wait: settings.approval_wait,
            cache: (!settings.cache_allow.is_zero()).then(|| Cache::new(settings.cache_allow)),
            identity: None,
            holds: AtomicUsize::new(0),
            max_holds: MAX_HOLDS,
        }
    }

    /// with_max_holds changes how many calls may wait for a person at once.
    pub fn with_max_holds(mut self, n: usize) -> Shield {
        self.max_holds = n;
        self
    }

    /// with_identity has this plane log in as an agent for every call it is not
    /// given a token for: the stdio wrap, which has one agent.
    pub fn with_identity(mut self, identity: Identity) -> Shield {
        self.identity = Some(identity);
        self
    }

    /// The agent this plane acts for, when it has an identity of its own.
    pub fn agent(&self) -> Option<&str> {
        self.identity.as_ref().map(|i| i.agent.as_str())
    }

    /// decide asks about one call. token is the one the agent brought, if any;
    /// without one, the wrap's own identity is used.
    pub fn decide(&self, token: Option<&str>, server: &str, tool: &str, args: &Value) -> Verdict {
        self.ask(token, server, tool, args, true)
    }

    /// observe is decide for a plane that only watches: a call that needs a
    /// person is reported as held, at once, without waiting for one.
    pub fn observe(&self, token: Option<&str>, server: &str, tool: &str, args: &Value) -> Verdict {
        self.ask(token, server, tool, args, false)
    }

    fn ask(
        &self,
        token: Option<&str>,
        server: &str,
        tool: &str,
        args: &Value,
        wait: bool,
    ) -> Verdict {
        let token = match (token, &self.identity) {
            (Some(t), _) => Some(t.to_string()),
            (None, Some(id)) => match id.token(&*self.auth) {
                Ok(t) => Some(t),
                Err(Failure::Unreachable(e)) => {
                    return Verdict::Unchecked(format!("login as {}: {e}", id.agent));
                }
                Err(Failure::Refused(e)) => {
                    return Verdict::Deny(Decided {
                        step: "login-refused".into(),
                        reason: format!(
                            "the control plane would not log {} in, so the call was not made: {e}",
                            id.agent
                        ),
                        ..Decided::default()
                    });
                }
            },
            (None, None) => None,
        };
        let key = self
            .cache
            .as_ref()
            .map(|_| cache_key(token.as_deref(), server, tool, args));
        if let (Some(cache), Some(k)) = (&self.cache, &key)
            && cache.fresh(k)
        {
            return Verdict::Allow(Decided {
                agent: self.agent().map(str::to_string),
                step: "remembered".into(),
                reason: "the same call was allowed a moment ago".into(),
                ..Decided::default()
            });
        }
        let answer = match self.auth.authorize(server, tool, args, token.as_deref()) {
            Ok(a) => a,
            Err(Failure::Unreachable(e)) => return Verdict::Unchecked(e),
            Err(Failure::Refused(e)) => {
                return Verdict::Deny(Decided {
                    step: "control-plane-refused".into(),
                    reason: format!(
                        "the control plane refused to decide this call, so it was not made: {e}"
                    ),
                    ..Decided::default()
                });
            }
        };
        match answer.decision.as_str() {
            "allow" => {
                if let (Some(cache), Some(k)) = (&self.cache, key) {
                    // Only what a role or a rule allowed: an approval is spent,
                    // and the risk behind an allow changes.
                    if matches!(answer.step.as_str(), "allowed" | "allow-rule") {
                        cache.put(k);
                    }
                }
                Verdict::Allow(decided(&answer))
            }
            "deny" => Verdict::Deny(decided(&answer)),
            "ask" if !wait => Verdict::Held(decided(&answer)),
            "ask" => self.hold(answer, token.as_deref(), server, tool, args),
            other => Verdict::Deny(Decided {
                step: "unknown-answer".into(),
                reason: format!(
                    "the control plane gave an answer VEIL does not know ({other:?}), so the call was not made"
                ),
                ..decided(&answer)
            }),
        }
    }

    /// hold waits for the people asked to approve a call. When they have,
    /// it decides the call again: that second decision spends the approval,
    /// with the token, the agent, its roles, the policy and its risk checked
    /// as they are now.
    fn hold(
        &self,
        asked: Answer,
        token: Option<&str>,
        server: &str,
        tool: &str,
        args: &Value,
    ) -> Verdict {
        let Some(id) = asked.approval.clone() else {
            return Verdict::Deny(Decided {
                step: "bad-answer".into(),
                reason: "the control plane asked for approval without naming a request, so the call was not made".into(),
                ..decided(&asked)
            });
        };
        // Counted while it waits, and let go when this call is decided.
        struct Hold<'a>(&'a AtomicUsize);
        impl Drop for Hold<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        if self.holds.fetch_add(1, Ordering::SeqCst) >= self.max_holds {
            self.holds.fetch_sub(1, Ordering::SeqCst);
            return Verdict::Held(Decided {
                reason: format!(
                    "{} calls are already waiting for a person to approve them; request {id} is open, so make the call again when one is answered",
                    self.max_holds
                ),
                approval: Some(id),
                ..decided(&asked)
            });
        }
        let _hold = Hold(&self.holds);
        let deadline = Instant::now() + self.wait;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let secs = left.as_secs().min(WAIT_POLL);
            // The control plane has said this call needs a person. Whatever goes
            // wrong from here, the call is held: never forwarded.
            let state = match self.auth.approval(&id, secs) {
                Ok(s) => s,
                Err(e) => {
                    return Verdict::Held(Decided {
                        reason: format!(
                            "could not read the answer to request {id}, so the call was held: {e}"
                        ),
                        approval: Some(id),
                        ..decided(&asked)
                    });
                }
            };
            match state.status.as_str() {
                "approved" => {
                    let again = match self.auth.authorize(server, tool, args, token) {
                        Ok(a) => a,
                        Err(e) => {
                            return Verdict::Held(Decided {
                                reason: format!(
                                    "request {id} was approved, but the call could not be decided again, so it was held: {e}"
                                ),
                                approval: Some(id),
                                ..decided(&asked)
                            });
                        }
                    };
                    return match again.decision.as_str() {
                        "allow" => Verdict::Allow(Decided {
                            approval: again.approval.clone().or(Some(id)),
                            ..decided(&again)
                        }),
                        "deny" => Verdict::Deny(decided(&again)),
                        _ => Verdict::Held(Decided {
                            reason: format!(
                                "request {id} was approved, but the call needs approval again"
                            ),
                            ..decided(&again)
                        }),
                    };
                }
                "denied" => {
                    let note = state.note.filter(|n| !n.is_empty()).unwrap_or_default();
                    return Verdict::Deny(Decided {
                        agent: asked.agent,
                        step: "approval-denied".into(),
                        reason: format!("a person denied this call (request {id}){note}"),
                        approval: Some(id),
                        ..Decided::default()
                    });
                }
                "pending" => {
                    if Instant::now() >= deadline {
                        return Verdict::Held(Decided {
                            reason: format!(
                                "nobody approved request {id} within {}s; approve it, then make the call again",
                                self.wait.as_secs()
                            ),
                            approval: Some(id),
                            ..decided(&asked)
                        });
                    }
                    if secs == 0 {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
                other => {
                    return Verdict::Held(Decided {
                        reason: format!(
                            "request {id} is {other}; make the call again to ask afresh"
                        ),
                        approval: Some(id),
                        ..decided(&asked)
                    });
                }
            }
        }
    }
}

fn decided(a: &Answer) -> Decided {
    Decided {
        agent: a.agent.clone(),
        step: a.step.clone(),
        rule: a.rule.clone().filter(|r| !r.is_empty()),
        reason: a.reason.clone(),
        approval: a.approval.clone(),
    }
}

/// Cache remembers calls the control plane allowed, for a short time.
struct Cache {
    ttl: Duration,
    seen: Mutex<HashMap<[u8; 32], Instant>>,
}

impl Cache {
    fn new(ttl: Duration) -> Cache {
        Cache {
            ttl,
            seen: Mutex::new(HashMap::new()),
        }
    }

    fn fresh(&self, key: &[u8; 32]) -> bool {
        self.seen
            .lock()
            .unwrap()
            .get(key)
            .is_some_and(|t| t.elapsed() < self.ttl)
    }

    fn put(&self, key: [u8; 32]) {
        let mut seen = self.seen.lock().unwrap();
        if seen.len() >= CACHE_MAX {
            let ttl = self.ttl;
            seen.retain(|_, t| t.elapsed() < ttl);
            if seen.len() >= CACHE_MAX {
                seen.clear();
            }
        }
        seen.insert(key, Instant::now());
    }
}

/// cache_key names a call by who asked and exactly what was asked.
fn cache_key(token: Option<&str>, server: &str, tool: &str, args: &Value) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [token.unwrap_or(""), server, tool, &args.to_string()] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.finalize().into()
}

/// Identity is an agent's own key, and the token it has been lent.
pub struct Identity {
    pub agent: String,
    key: Ed25519KeyPair,
    key_id: String,
    aud: Vec<String>,
    held: Mutex<Option<Token>>,
}

struct Token {
    value: String,
    /// When to ask for a fresh one: two thirds of the way through.
    renew_at: Instant,
    expires_at: Instant,
}

impl Identity {
    /// from_file reads an agent's private key: a 32-byte seed in base64 on one
    /// line, as `veilctl agent keygen` writes it. aud names the data planes the
    /// token may be used on.
    pub fn from_file(agent: &str, path: &Path, aud: Vec<String>) -> Result<Identity, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(path)
                && meta.permissions().mode() & 0o077 != 0
            {
                eprintln!(
                    "veil: warning: {} holds an agent's private key and others can read it: chmod 600",
                    path.display()
                );
            }
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let seed = b64_decode(text.trim())
            .filter(|s| s.len() == 32)
            .ok_or_else(|| {
                format!(
                    "{}: an agent key file holds a 32-byte seed, in base64",
                    path.display()
                )
            })?;
        let key = Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|_| format!("{}: not a usable Ed25519 seed", path.display()))?;
        Ok(Identity::new(agent, key, aud))
    }

    /// from_seed is an identity for a key given as its 32-byte seed.
    pub fn from_seed(agent: &str, seed: &[u8], aud: Vec<String>) -> Result<Identity, String> {
        let key = Ed25519KeyPair::from_seed_unchecked(seed)
            .map_err(|_| "not a usable Ed25519 seed".to_string())?;
        Ok(Identity::new(agent, key, aud))
    }

    fn new(agent: &str, key: Ed25519KeyPair, aud: Vec<String>) -> Identity {
        let sum = Sha256::digest(key.public_key().as_ref());
        Identity {
            agent: agent.to_string(),
            key_id: sum[..8].iter().map(|b| format!("{b:02x}")).collect(),
            key,
            aud,
            held: Mutex::new(None),
        }
    }

    /// The id of the agent's public key, as the control plane knows it.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// login_body is a signed login request. The request is signed as the bytes
    /// that are sent, under a domain of its own.
    pub fn login_body(&self, now_ms: u64, nonce: &str) -> Vec<u8> {
        let mut req = json!({
            "agent": self.agent,
            "key_id": self.key_id,
            "time_ms": now_ms,
            "nonce": nonce,
        });
        if !self.aud.is_empty() {
            req["aud"] = json!(self.aud);
        }
        let raw = req.to_string();
        let mut signed = LOGIN_DOMAIN.to_vec();
        signed.extend_from_slice(raw.as_bytes());
        let sig = self.key.sign(&signed);
        json!({"request": b64_encode(raw.as_bytes()), "signature": b64_encode(sig.as_ref())})
            .to_string()
            .into_bytes()
    }

    /// token is a token that is good for now, logging in when it must. A login
    /// that fails leaves the one in hand in use until it runs out.
    pub fn token(&self, auth: &dyn Authorizer) -> Result<String, Failure> {
        let mut held = self.held.lock().unwrap();
        if let Some(t) = held.as_ref()
            && Instant::now() < t.renew_at
        {
            return Ok(t.value.clone());
        }
        match self.login(auth) {
            Ok(t) => {
                let v = t.value.clone();
                *held = Some(t);
                Ok(v)
            }
            Err(e) => match held.as_ref() {
                Some(t) if Instant::now() < t.expires_at => Ok(t.value.clone()),
                _ => Err(e),
            },
        }
    }

    fn login(&self, auth: &dyn Authorizer) -> Result<Token, Failure> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let mut nonce = [0u8; 16];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| Failure::Refused("no random numbers to make a login with".to_string()))?;
        let nonce: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let got = auth.login(self.login_body(now_ms, &nonce))?;
        let left = got.expires_ms - now_ms as i64;
        if left < 2_000 {
            return Err(Failure::Refused(
                "the control plane gave a token that is already over".into(),
            ));
        }
        let life = Duration::from_millis(left as u64);
        let now = Instant::now();
        Ok(Token {
            value: got.token,
            renew_at: now + life * 2 / 3,
            expires_at: now + life,
        })
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// b64_encode writes standard base64, with padding.
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// b64_decode reads standard base64 with padding, and nothing else.
pub fn b64_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (n, quad) in bytes.chunks(4).enumerate() {
        let last = (n + 1) * 4 == bytes.len();
        let pad = quad.iter().rev().take_while(|b| **b == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut v = 0u32;
        for (i, b) in quad.iter().enumerate() {
            let d = if i >= 4 - pad {
                0
            } else {
                B64.iter().position(|c| c == b)? as u32
            };
            v = v << 6 | d;
        }
        // Padding must carry nothing: the unused bits are zero.
        if (pad == 1 && v & 0xff != 0) || (pad == 2 && v & 0xffff != 0) {
            return None;
        }
        out.extend_from_slice(&v.to_be_bytes()[1..4 - pad]);
    }
    Some(out)
}

/// A control plane that says what it is told, for tests of the shield and of
/// the guards that use it.
#[cfg(test)]
pub mod testing {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A control plane that says what it is told, and counts what it is asked.
    #[derive(Default)]
    pub struct Fake {
        pub answers: Mutex<Vec<Result<Answer, Failure>>>,
        pub states: Mutex<Vec<Result<Approval, Failure>>>,
        pub logins: Mutex<Vec<Result<Login, Failure>>>,
        pub asked: Mutex<Vec<(String, String, Option<String>)>>,
        pub waits: AtomicUsize,
        pub login_bodies: Mutex<Vec<Vec<u8>>>,
        /// How long each wait on an approval takes.
        pub delay: Mutex<Duration>,
    }

    impl Authorizer for Fake {
        fn authorize(
            &self,
            server: &str,
            tool: &str,
            _args: &Value,
            token: Option<&str>,
        ) -> Result<Answer, Failure> {
            self.asked.lock().unwrap().push((
                server.into(),
                tool.into(),
                token.map(str::to_string),
            ));
            let mut a = self.answers.lock().unwrap();
            if a.is_empty() {
                return Err(unreachable("nothing left to say"));
            }
            a.remove(0)
        }
        fn approval(&self, _id: &str, _wait: u64) -> Result<Approval, Failure> {
            self.waits.fetch_add(1, Ordering::SeqCst);
            let delay = *self.delay.lock().unwrap();
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            let mut s = self.states.lock().unwrap();
            if s.is_empty() {
                return Err(unreachable("nothing left to say"));
            }
            s.remove(0)
        }
        fn login(&self, body: Vec<u8>) -> Result<Login, Failure> {
            self.login_bodies.lock().unwrap().push(body);
            let mut l = self.logins.lock().unwrap();
            if l.is_empty() {
                return Err(refused("login refused"));
            }
            l.remove(0)
        }
    }

    pub fn unreachable(why: &str) -> Failure {
        Failure::Unreachable(why.to_string())
    }

    pub fn refused(why: &str) -> Failure {
        Failure::Refused(why.to_string())
    }

    pub fn answer(decision: &str, step: &str) -> Result<Answer, Failure> {
        Ok(Answer {
            decision: decision.into(),
            step: step.into(),
            rule: None,
            reason: format!("{decision} by {step}"),
            agent: Some("finance-agent".into()),
            approval: None,
        })
    }

    pub fn ask(id: &str) -> Result<Answer, Failure> {
        let mut a = answer("ask", "ask-rule").unwrap();
        a.approval = Some(id.into());
        Ok(a)
    }

    pub fn state(status: &str) -> Result<Approval, Failure> {
        Ok(Approval {
            status: status.into(),
            note: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use std::sync::atomic::Ordering;

    fn settings(wait: u64, cache: u64) -> config::Shield {
        config::Shield {
            enabled: true,
            approval_wait: Duration::from_secs(wait),
            cache_allow: Duration::from_secs(cache),
        }
    }

    fn shield(fake: &Arc<Fake>) -> Shield {
        Shield::new(fake.clone(), &settings(2, 0))
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n.max(1) as u64) as usize
        }
        fn text(&mut self, n: usize) -> String {
            let pool = [
                'a', 'A', 'l', 'o', 'w', ' ', '\0', '=', '+', '/', '-', '_', 'Z', '9', '\u{202e}',
                'é',
            ];
            (0..self.below(n))
                .map(|_| pool[self.below(pool.len())])
                .collect()
        }
    }

    fn rounds() -> usize {
        std::env::var("VEIL_FUZZ_ITERS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(3000)
    }

    #[test]
    fn fuzz_base64_is_canonical_and_never_panics() {
        let mut rng = Rng(7);
        for _ in 0..rounds() {
            let data: Vec<u8> = (0..rng.below(40)).map(|_| rng.next() as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&data)).as_deref(), Some(&data[..]));
            // Whatever text decodes, decodes from exactly one spelling of it: one
            // character of a real encoding changed, as well as plain noise.
            let mut near: Vec<char> = b64_encode(&data).chars().collect();
            if !near.is_empty() {
                let at = near.len() - 1 - rng.below(near.len().min(3));
                near[at] = ['A', 'B', 'Q', 'f', '/', '+', '='][rng.below(7)];
                let near: String = near.into_iter().collect();
                if let Some(bytes) = b64_decode(&near) {
                    assert_eq!(b64_encode(&bytes), near, "{near:?}");
                }
            }
            let text = rng.text(24);
            if let Some(bytes) = b64_decode(&text) {
                assert_eq!(
                    b64_encode(&bytes),
                    text,
                    "{text:?} decoded from a spelling that is not the canonical one"
                );
            }
        }
    }

    #[test]
    fn fuzz_only_an_exact_allow_lets_a_call_through_and_only_an_outage_is_unchecked() {
        let mut rng = Rng(11);
        for _ in 0..rounds() {
            let decision = match rng.below(4) {
                0 => "allow".to_string(),
                1 => [
                    "deny", "ask", "ALLOW", "allow ", " allow", "allow\0", "", "approved",
                ][rng.below(8)]
                .to_string(),
                _ => rng.text(8),
            };
            let reply = match rng.below(5) {
                0 => Err(unreachable("down")),
                1 => Err(refused("no")),
                _ => answer(&decision, &rng.text(6)),
            };
            let outage = matches!(reply, Err(Failure::Unreachable(_)));
            let refusal = matches!(reply, Err(Failure::Refused(_)));
            let exact = matches!(&reply, Ok(a) if a.decision == "allow");
            let fake = Arc::new(Fake::default());
            fake.answers.lock().unwrap().push(reply);
            let verdict = shield(&fake).decide(None, "s", "t", &json!({}));
            match verdict {
                Verdict::Allow(_) => assert!(exact, "{decision:?} let a call through"),
                Verdict::Unchecked(_) => assert!(outage, "{decision:?} left a call unchecked"),
                Verdict::Deny(_) | Verdict::Held(_) => assert!(!exact && !outage, "{decision:?}"),
            }
            if refusal {
                assert!(matches!(verdict, Verdict::Deny(_)));
            }
        }
    }

    #[test]
    fn base64_round_trips_and_refuses_what_is_not_base64() {
        for (plain, coded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64_encode(plain.as_bytes()), coded);
            assert_eq!(b64_decode(coded).unwrap(), plain.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(b64_decode(&b64_encode(&all)).unwrap(), all);
        for bad in [
            "Zg=", "Zg", "Zm9v=", "=Zm9", "Zg==Zg==", "Zm9!", "Zh==", "Zm9=", "Z===", "Zm 9",
        ] {
            assert_eq!(b64_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_allow_is_an_allow_a_deny_a_deny() {
        let fake = Arc::new(Fake::default());
        fake.answers
            .lock()
            .unwrap()
            .extend([answer("allow", "allowed"), answer("deny", "deny-rule")]);
        let s = shield(&fake);
        let v = s.decide(Some("tok"), "files", "read", &json!({}));
        assert!(
            matches!(&v, Verdict::Allow(d) if d.step == "allowed" && d.agent.as_deref() == Some("finance-agent")),
            "{v:?}"
        );
        let v = s.decide(Some("tok"), "files", "write", &json!({}));
        assert!(
            matches!(&v, Verdict::Deny(d) if d.step == "deny-rule" && d.by() == "deny-rule"),
            "{v:?}"
        );
        let asked = fake.asked.lock().unwrap();
        assert_eq!(
            asked[0],
            ("files".into(), "read".into(), Some("tok".into()))
        );
    }

    #[test]
    fn a_rule_that_decided_is_named_in_by() {
        let d = Decided {
            step: "deny-rule".into(),
            rule: Some("no-deletes".into()),
            ..Decided::default()
        };
        assert_eq!(d.by(), "deny-rule:no-deletes");
    }

    #[test]
    fn a_control_plane_that_cannot_be_asked_is_unchecked_and_so_is_nonsense() {
        let fake = Arc::new(Fake::default());
        fake.answers.lock().unwrap().extend([
            Err(unreachable("cannot reach the control plane")),
            answer("maybe", "x"),
        ]);
        let s = shield(&fake);
        assert!(
            matches!(s.decide(None, "a", "b", &json!({})), Verdict::Unchecked(e) if e.contains("cannot reach"))
        );
        assert!(
            matches!(s.decide(None, "a", "b", &json!({})), Verdict::Deny(d) if d.step == "unknown-answer" && d.reason.contains("does not know"))
        );
    }

    #[test]
    fn once_the_control_plane_has_spoken_nothing_but_an_allow_lets_a_call_through() {
        let say = |answers: Vec<Result<Answer, Failure>>,
                   states: Vec<Result<Approval, Failure>>| {
            let fake = Arc::new(Fake::default());
            fake.answers.lock().unwrap().extend(answers);
            fake.states.lock().unwrap().extend(states);
            shield(&fake).decide(None, "files", "read", &json!({}))
        };
        let step = |v: &Verdict| match v {
            Verdict::Deny(d) => format!("deny:{}", d.step),
            Verdict::Held(_) => "held".to_string(),
            Verdict::Allow(_) => "allow".to_string(),
            Verdict::Unchecked(_) => "unchecked".to_string(),
        };
        // Refusals and nonsense are denials, whatever `fail` is set to.
        assert_eq!(
            step(&say(vec![Err(refused("401 bad plane token"))], vec![])),
            "deny:control-plane-refused"
        );
        assert_eq!(
            step(&say(vec![answer("teleport", "x")], vec![])),
            "deny:unknown-answer"
        );
        assert_eq!(
            step(&say(vec![answer("ask", "ask-rule")], vec![])),
            "deny:bad-answer"
        );
        // Only an outage is unchecked.
        assert_eq!(
            step(&say(vec![Err(unreachable("timeout"))], vec![])),
            "unchecked"
        );
        // Once asked, a failed or refused poll holds the call.
        assert_eq!(
            step(&say(vec![ask("req1")], vec![Err(unreachable("dropped"))])),
            "held"
        );
        assert_eq!(
            step(&say(vec![ask("req1")], vec![Err(refused("bad id"))])),
            "held"
        );
        // Approved, but the second decision cannot be had: held, not forwarded.
        assert_eq!(
            step(&say(
                vec![ask("req1"), Err(unreachable("dropped"))],
                vec![state("approved")]
            )),
            "held"
        );
        assert_eq!(
            step(&say(
                vec![ask("req1"), Err(refused("5xx"))],
                vec![state("approved")]
            )),
            "held"
        );
    }

    #[test]
    fn an_ask_waits_then_decides_the_call_again_and_that_decides() {
        let fake = Arc::new(Fake::default());
        fake.answers
            .lock()
            .unwrap()
            .extend([ask("req1"), answer("allow", "approved")]);
        fake.states
            .lock()
            .unwrap()
            .extend([state("pending"), state("approved")]);
        let s = shield(&fake);
        let v = s.decide(Some("tok"), "mail", "send", &json!({"to": "x"}));
        assert!(
            matches!(&v, Verdict::Allow(d) if d.step == "approved"),
            "{v:?}"
        );
        // Asked twice: the call, and the call again once it was approved.
        let asked = fake.asked.lock().unwrap();
        assert_eq!(asked.len(), 2);
        assert_eq!(asked[1].2.as_deref(), Some("tok"));
        assert_eq!(fake.waits.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn an_approval_that_the_second_decision_refuses_is_refused() {
        // Approved, but by the time the call is decided again the agent is gone.
        let fake = Arc::new(Fake::default());
        fake.answers
            .lock()
            .unwrap()
            .extend([ask("req1"), answer("deny", "bad-token")]);
        fake.states.lock().unwrap().push(state("approved"));
        let v = shield(&fake).decide(Some("tok"), "mail", "send", &json!({}));
        assert!(
            matches!(&v, Verdict::Deny(d) if d.step == "bad-token"),
            "{v:?}"
        );
    }

    #[test]
    fn an_approved_call_that_needs_approval_again_is_held_not_looped() {
        let fake = Arc::new(Fake::default());
        fake.answers
            .lock()
            .unwrap()
            .extend([ask("req1"), ask("req2")]);
        fake.states.lock().unwrap().push(state("approved"));
        let v = shield(&fake).decide(Some("tok"), "mail", "send", &json!({}));
        assert!(
            matches!(&v, Verdict::Held(d) if d.reason.contains("approved, but")),
            "{v:?}"
        );
        assert_eq!(fake.asked.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_denial_by_a_person_denies_with_their_note() {
        let fake = Arc::new(Fake::default());
        fake.answers.lock().unwrap().push(ask("req1"));
        fake.states.lock().unwrap().push(Ok(Approval {
            status: "denied".into(),
            note: Some(": dave says \"no\"".into()),
        }));
        let v = shield(&fake).decide(Some("tok"), "mail", "send", &json!({}));
        assert!(
            matches!(&v, Verdict::Deny(d) if d.step == "approval-denied" && d.reason.contains("dave") && d.approval.as_deref() == Some("req1")),
            "{v:?}"
        );
        // The call is not asked again after a denial.
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn only_so_many_calls_wait_for_a_person_at_once() {
        let fake = Arc::new(Fake::default());
        *fake.delay.lock().unwrap() = Duration::from_millis(400);
        fake.answers
            .lock()
            .unwrap()
            .extend((0..4).map(|i| ask(&format!("a1b2c3d4e5f6071{i}"))));
        fake.states
            .lock()
            .unwrap()
            .extend((0..40).map(|_| state("pending")));
        let s = Arc::new(Shield::new(fake.clone(), &settings(1, 0)).with_max_holds(2));
        let handles: Vec<_> = (0..3)
            .map(|i| {
                let s = s.clone();
                // Staggered, so the first two are waiting when the third comes.
                std::thread::sleep(Duration::from_millis(40 * i));
                std::thread::spawn(move || s.decide(Some("t"), "mail", "send", &json!({"i": i})))
            })
            .collect();
        let verdicts: Vec<Verdict> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let crowded = verdicts
            .iter()
            .filter(|v| matches!(v, Verdict::Held(d) if d.reason.contains("already waiting")))
            .count();
        assert_eq!(crowded, 1, "{verdicts:?}");
        // And the holds are let go: a later call waits as normal.
        assert_eq!(s.holds.load(Ordering::SeqCst), 0);
        fake.answers.lock().unwrap().push(ask("a1b2c3d4e5f60719"));
        *fake.delay.lock().unwrap() = Duration::ZERO;
        let v = s.decide(Some("t"), "mail", "send", &json!({"i": 9}));
        assert!(
            matches!(&v, Verdict::Held(d) if d.reason.contains("nobody approved")),
            "{v:?}"
        );
    }

    #[test]
    fn nobody_answering_holds_the_call_when_the_wait_is_over() {
        let fake = Arc::new(Fake::default());
        fake.answers.lock().unwrap().push(ask("req1"));
        fake.states
            .lock()
            .unwrap()
            .extend((0..50).map(|_| state("pending")));
        let s = Shield::new(fake.clone(), &settings(1, 0));
        let start = Instant::now();
        let v = s.decide(Some("tok"), "mail", "send", &json!({}));
        assert!(
            matches!(&v, Verdict::Held(d) if d.reason.contains("nobody approved request req1") && d.approval.as_deref() == Some("req1")),
            "{v:?}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(
            fake.asked.lock().unwrap().len(),
            1,
            "the call must not be decided again without an approval"
        );
    }

    #[test]
    fn an_expired_or_spent_request_holds_the_call() {
        for status in ["expired", "used"] {
            let fake = Arc::new(Fake::default());
            fake.answers.lock().unwrap().push(ask("req1"));
            fake.states.lock().unwrap().push(state(status));
            let v = shield(&fake).decide(Some("tok"), "mail", "send", &json!({}));
            assert!(
                matches!(&v, Verdict::Held(d) if d.reason.contains(status)),
                "{status}: {v:?}"
            );
        }
    }

    #[test]
    fn an_ask_without_a_request_or_a_failed_wait_is_unchecked() {
        let fake = Arc::new(Fake::default());
        fake.answers.lock().unwrap().push(answer("ask", "ask-rule"));
        assert!(
            matches!(shield(&fake).decide(None, "a", "b", &json!({})), Verdict::Deny(d) if d.step == "bad-answer")
        );
        let fake = Arc::new(Fake::default());
        fake.answers.lock().unwrap().push(ask("req1"));
        fake.states
            .lock()
            .unwrap()
            .push(Err(unreachable("control plane down")));
        assert!(
            matches!(shield(&fake).decide(None, "a", "b", &json!({})), Verdict::Held(d) if d.reason.contains("down"))
        );
    }

    #[test]
    fn allows_are_remembered_only_when_asked_to_and_only_the_plain_kind() {
        let fake = Arc::new(Fake::default());
        fake.answers.lock().unwrap().extend([
            answer("allow", "allowed"),
            answer("allow", "approved"),
            answer("allow", "approved"),
            answer("allow", "allowed"),
        ]);
        let s = Shield::new(fake.clone(), &settings(1, 30));
        let args = json!({"path": "a"});
        assert!(matches!(
            s.decide(Some("t"), "f", "r", &args),
            Verdict::Allow(_)
        ));
        // The same call again is not asked about.
        assert!(
            matches!(s.decide(Some("t"), "f", "r", &args), Verdict::Allow(d) if d.step == "remembered")
        );
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
        // Another argument, another token or another tool is another call.
        assert!(
            matches!(s.decide(Some("t"), "f", "r", &json!({"path": "b"})), Verdict::Allow(d) if d.step == "approved")
        );
        assert!(
            matches!(s.decide(Some("u"), "f", "r", &args), Verdict::Allow(d) if d.step == "approved")
        );
        assert!(
            matches!(s.decide(Some("t"), "f", "w", &args), Verdict::Allow(d) if d.step == "allowed")
        );
        assert_eq!(fake.asked.lock().unwrap().len(), 4);
        // An approved allow is a spent approval: never remembered.
        assert!(matches!(
            s.decide(Some("t"), "f", "r", &json!({"path": "b"})),
            Verdict::Unchecked(_)
        ));
        // With no cache, nothing is.
        let fake = Arc::new(Fake::default());
        fake.answers
            .lock()
            .unwrap()
            .extend([answer("allow", "allowed"), answer("allow", "allowed")]);
        let s = shield(&fake);
        s.decide(Some("t"), "f", "r", &args);
        s.decide(Some("t"), "f", "r", &args);
        assert_eq!(fake.asked.lock().unwrap().len(), 2);
    }

    #[test]
    fn the_allow_cache_forgets_after_its_time_and_stays_bounded() {
        let c = Cache::new(Duration::from_millis(50));
        let k = cache_key(Some("t"), "s", "x", &json!({}));
        assert!(!c.fresh(&k));
        c.put(k);
        assert!(c.fresh(&k));
        std::thread::sleep(Duration::from_millis(70));
        assert!(!c.fresh(&k));
        let c = Cache::new(Duration::from_secs(60));
        for i in 0..CACHE_MAX * 2 {
            c.put(cache_key(None, "s", "x", &json!({"i": i})));
            assert!(c.seen.lock().unwrap().len() <= CACHE_MAX);
        }
        // Parts do not run together: ("ab","c") is not ("a","bc").
        assert_ne!(
            cache_key(None, "ab", "c", &json!({})),
            cache_key(None, "a", "bc", &json!({}))
        );
    }

    fn identity() -> Identity {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
        Identity::new("finance-agent", key, vec!["laptop".into()])
    }

    #[test]
    fn a_login_is_signed_as_the_bytes_that_are_sent_under_its_own_domain() {
        let id = identity();
        let body = id.login_body(1_700_000_000_000, "00112233445566778899aabbccddeeff");
        let v: Value = serde_json::from_slice(&body).unwrap();
        let raw = b64_decode(v["request"].as_str().unwrap()).unwrap();
        let sig = b64_decode(v["signature"].as_str().unwrap()).unwrap();
        let req: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(req["agent"], "finance-agent");
        assert_eq!(req["key_id"], id.key_id());
        assert_eq!(req["time_ms"], 1_700_000_000_000u64);
        assert_eq!(req["nonce"], "00112233445566778899aabbccddeeff");
        assert_eq!(req["aud"], json!(["laptop"]));
        let public = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            id.key.public_key().as_ref(),
        );
        let mut signed = LOGIN_DOMAIN.to_vec();
        signed.extend_from_slice(&raw);
        public
            .verify(&signed, &sig)
            .expect("the signature covers the domain and the request bytes");
        // Not the bytes alone: the domain is part of what is signed.
        assert!(public.verify(&raw, &sig).is_err());
        // A different seed makes a different key id, 16 hex digits.
        assert_eq!(id.key_id().len(), 16);
    }

    #[test]
    fn the_key_id_is_the_first_eight_bytes_of_the_keys_hash() {
        // The control plane names a key this way; a mismatch is a login refused.
        let id = identity();
        let sum = Sha256::digest(id.key.public_key().as_ref());
        let want: String = sum[..8].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(id.key_id(), want);
    }

    fn login_ok(token: &str, life_ms: i64) -> Result<Login, Failure> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        Ok(Login {
            token: token.into(),
            expires_ms: now + life_ms,
        })
    }

    #[test]
    fn a_token_is_kept_until_two_thirds_through_and_then_renewed() {
        let fake = Arc::new(Fake::default());
        fake.logins
            .lock()
            .unwrap()
            .extend([login_ok("one", 3_000), login_ok("two", 300_000)]);
        let id = identity();
        assert_eq!(id.token(&*fake).unwrap(), "one");
        assert_eq!(id.token(&*fake).unwrap(), "one", "kept");
        assert_eq!(fake.login_bodies.lock().unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(2_100));
        assert_eq!(id.token(&*fake).unwrap(), "two", "renewed");
        assert_eq!(fake.login_bodies.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_failed_renewal_keeps_the_token_in_hand_until_it_runs_out() {
        let fake = Arc::new(Fake::default());
        fake.logins.lock().unwrap().push(login_ok("one", 3_000));
        let id = identity();
        assert_eq!(id.token(&*fake).unwrap(), "one");
        std::thread::sleep(Duration::from_millis(2_100));
        // The control plane has gone: the token still has a second left.
        assert_eq!(id.token(&*fake).unwrap(), "one");
        std::thread::sleep(Duration::from_millis(1_100));
        assert!(
            id.token(&*fake).is_err(),
            "a token that ran out is not used"
        );
        // And a first login that fails is an error.
        assert!(identity().token(&*fake).is_err());
    }

    #[test]
    fn a_token_that_is_already_over_is_refused() {
        let fake = Arc::new(Fake::default());
        fake.logins.lock().unwrap().push(login_ok("old", 500));
        assert!(
            identity()
                .token(&*fake)
                .unwrap_err()
                .to_string()
                .contains("already over")
        );
    }

    #[test]
    fn the_wrap_logs_in_for_itself_and_a_header_token_is_used_as_it_is() {
        let fake = Arc::new(Fake::default());
        fake.logins
            .lock()
            .unwrap()
            .push(login_ok("wrap-token", 300_000));
        fake.answers
            .lock()
            .unwrap()
            .extend([answer("allow", "allowed"), answer("allow", "allowed")]);
        let s = shield(&fake).with_identity(identity());
        assert_eq!(s.agent(), Some("finance-agent"));
        s.decide(None, "files", "read", &json!({}));
        s.decide(Some("their-token"), "files", "read", &json!({}));
        let asked = fake.asked.lock().unwrap();
        assert_eq!(asked[0].2.as_deref(), Some("wrap-token"));
        assert_eq!(asked[1].2.as_deref(), Some("their-token"));
    }

    #[test]
    fn a_wrap_whose_login_is_refused_is_denied_and_one_that_cannot_reach_is_unchecked() {
        let fake = Arc::new(Fake::default());
        let s = shield(&fake).with_identity(identity());
        let v = s.decide(None, "files", "read", &json!({}));
        assert!(
            matches!(&v, Verdict::Deny(d) if d.step == "login-refused" && d.reason.contains("log finance-agent in")),
            "{v:?}"
        );
        assert!(
            fake.asked.lock().unwrap().is_empty(),
            "no call may be asked without the agent's token, as if it had none"
        );
        let fake = Arc::new(Fake::default());
        fake.logins
            .lock()
            .unwrap()
            .push(Err(unreachable("connection refused")));
        let s = shield(&fake).with_identity(identity());
        let v = s.decide(None, "files", "read", &json!({}));
        assert!(
            matches!(&v, Verdict::Unchecked(e) if e.contains("connection refused")),
            "{v:?}"
        );
        assert!(fake.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn an_agent_key_file_is_a_base64_seed() {
        let dir = std::env::temp_dir().join(format!("veil-shield-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("agent.key");
        std::fs::write(&path, format!("{}\n", b64_encode(&[7u8; 32]))).unwrap();
        let id = Identity::from_file("finance-agent", &path, vec![]).unwrap();
        assert_eq!(id.key_id(), identity().key_id());
        for bad in [
            "",
            "not base64!",
            &b64_encode(&[1u8; 16]),
            &b64_encode(&[1u8; 33]),
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(Identity::from_file("a", &path, vec![]).is_err(), "{bad:?}");
        }
        assert!(Identity::from_file("a", &dir.join("missing"), vec![]).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
