//! Configuration: where VEIL listens, what it does, and where it forwards.
//!
//! ```toml
//! listen = "127.0.0.1:8787"
//! mode = "enforce"            # or "monitor": log what enforce would do, change nothing
//! audit = "-"                 # stdout, or a file to append JSON lines to
//!
//! [[routes]]
//! prefix = "/openai"          # stripped before forwarding
//! upstream = "https://api.openai.com"
//! format = "openai"           # anthropic, openai, or auto (from the path)
//!
//! [[routes]]
//! prefix = "/"
//! upstream = "https://api.anthropic.com"
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use hyper::Uri;
use serde::{Deserialize, Serialize};

use std::path::PathBuf;

use crate::classify::Settings;
use crate::detect::Policy;
use crate::inspect::Format;
use crate::limits::Limits;
use crate::pins::Pins;
use crate::rules::{self, Rules};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Redact findings and refuse what cannot be checked.
    #[default]
    Enforce,
    /// Forward everything unchanged and log what enforce would have done:
    /// the way to try VEIL on real traffic before trusting it.
    Monitor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteFormat {
    #[default]
    Auto,
    Anthropic,
    Openai,
    /// An MCP server over Streamable HTTP: tool calls and results are checked.
    Mcp,
}

/// What VEIL does with what it cannot check: a body it cannot read, a
/// detector or classifier that fails, a pins file it cannot use, an answer
/// that comes compressed. Closed refuses it; open lets it through unchecked,
/// and logs it so. Limits, the model allowlist, rules and size caps are not
/// failures to check, and hold either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fail {
    #[default]
    Closed,
    Open,
}

/// What to do with a tool that changed since it was pinned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnChange {
    /// Hold it back from the agent until `veil mcp approve`.
    #[default]
    Block,
    Log,
}

/// What to do with a tool never seen before.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnNew {
    /// Pin it and let it through: trust on first use.
    #[default]
    Allow,
    /// Hold it back until approved.
    Block,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct McpFile {
    pins: Option<String>,
    on_change: OnChange,
    on_new: OnNew,
    strip_invisible: bool,
    default: rules::Action,
    record_args: bool,
    rules: Vec<rules::RuleFile>,
}

impl Default for McpFile {
    fn default() -> Self {
        McpFile {
            pins: None,
            on_change: OnChange::Block,
            on_new: OnNew::Allow,
            strip_invisible: true,
            default: rules::Action::Allow,
            record_args: false,
            rules: Vec::new(),
        }
    }
}

/// The MCP firewall's settings, for `veil mcp wrap` and `format = "mcp"` routes.
#[derive(Clone, Debug)]
pub struct McpConfig {
    pub pins: PathBuf,
    pub on_change: OnChange,
    pub on_new: OnNew,
    /// Remove invisible characters from tool descriptions and results.
    pub strip_invisible: bool,
    /// Log each tool call's arguments, redacted, so a dry run can replay
    /// rules that read them.
    pub record_args: bool,
    pub rules: Rules,
}

/// The `[agentshield]` section, as written.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ShieldFile {
    #[serde(default)]
    enabled: bool,
    approval_wait: Option<String>,
    cache_allow: Option<String>,
}

/// AgentShield's settings: whether this data plane asks the control plane
/// about each tool call, how long it holds a call for a person, and how long it
/// may remember an allow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shield {
    pub enabled: bool,
    /// The longest a call is held waiting for a person to approve it.
    pub approval_wait: Duration,
    /// How long an allow may be reused for an identical call. Zero, the
    /// default, asks the control plane every time, so every call is decided and
    /// written to its decision log.
    pub cache_allow: Duration,
}

impl Default for Shield {
    fn default() -> Self {
        Shield {
            enabled: false,
            approval_wait: Duration::from_secs(60),
            cache_allow: Duration::ZERO,
        }
    }
}

const MAX_APPROVAL_WAIT: Duration = Duration::from_secs(600);
const MAX_CACHE_ALLOW: Duration = Duration::from_secs(60);

/// duration reads 250ms, 30s, 5m or 1h.
fn duration(key: &str, text: &str) -> Result<Duration, String> {
    let bad = || format!("{key} = {text:?}: want a number and ms, s, m or h, like 30s");
    let (digits, unit) = text.split_at(text.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?);
    let n: u64 = digits.parse().map_err(|_| bad())?;
    let scale = match unit {
        "ms" => return Ok(Duration::from_millis(n)),
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return Err(bad()),
    };
    n.checked_mul(scale)
        .map(Duration::from_secs)
        .ok_or_else(bad)
}

impl ShieldFile {
    fn build(self, control: bool) -> Result<Shield, String> {
        let mut s = Shield {
            enabled: self.enabled,
            ..Shield::default()
        };
        if let Some(t) = &self.approval_wait {
            s.approval_wait = duration("agentshield.approval_wait", t)?;
            if s.approval_wait < Duration::from_secs(1) || s.approval_wait > MAX_APPROVAL_WAIT {
                return Err("agentshield.approval_wait: want 1s to 10m".into());
            }
        }
        if let Some(t) = &self.cache_allow {
            s.cache_allow = duration("agentshield.cache_allow", t)?;
            if s.cache_allow > MAX_CACHE_ALLOW {
                return Err("agentshield.cache_allow: at most 1m".into());
            }
        }
        if s.enabled && !control {
            return Err(
                "agentshield is on, and it asks a control plane: add a [control] section".into(),
            );
        }
        Ok(s)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    listen: Option<String>,
    mode: Option<Mode>,
    #[serde(default)]
    fail: Fail,
    audit: Option<String>,
    #[serde(default)]
    detect: Policy,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    allow_models: Vec<String>,
    #[serde(default)]
    mcp: McpFile,
    #[serde(default)]
    classifier: crate::classify::Settings,
    #[serde(default)]
    routes: Vec<RouteFile>,
    control: Option<ControlFile>,
    #[serde(default)]
    agentshield: ShieldFile,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlFile {
    url: String,
    name: Option<String>,
    token_env: Option<String>,
    #[serde(default = "yes")]
    audit: bool,
    #[serde(default)]
    require: bool,
}

fn yes() -> bool {
    true
}

/// Control is how this data plane reaches a control plane, which then sets
/// its policy.
#[derive(Clone, Debug)]
pub struct Control {
    pub url: Uri,
    /// What this plane calls itself; the control plane checks it against
    /// the token.
    pub name: Option<String>,
    /// The environment variable that holds this plane's token.
    pub token_env: String,
    /// Send the audit log to the control plane as well.
    pub audit: bool,
    /// Serve nothing until the first policy is applied.
    pub require: bool,
}

/// Keys a policy cannot set: each data plane's own.
pub const LOCAL_KEYS: &[&str] = &[
    "listen",
    "audit",
    "routes",
    "control",
    "mcp.pins",
    "classifier.model",
    "classifier.threads",
    "classifier.cache",
    "agentshield",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    prefix: String,
    upstream: String,
    #[serde(default)]
    format: RouteFormat,
    /// For an MCP route, the server's name in pins, rules and the log.
    name: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Route {
    pub prefix: String,
    pub upstream: Uri,
    pub format: RouteFormat,
    pub name: String,
}

impl Route {
    /// The format of a request to path on this route.
    pub fn format_for(&self, path: &str) -> Option<Format> {
        match self.format {
            RouteFormat::Anthropic => Some(Format::Anthropic),
            RouteFormat::Openai => Some(Format::Openai),
            RouteFormat::Auto => Format::detect(path),
            RouteFormat::Mcp => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub mode: Mode,
    pub fail: Fail,
    pub audit: String,
    /// What to do with each category of finding, in requests and answers.
    pub detect: Policy,
    /// Per API key, across all routes.
    pub limits: Limits,
    /// Models a request may name: exact, or a prefix ending in *. Empty
    /// allows any.
    pub allow_models: Vec<String>,
    pub mcp: McpConfig,
    pub classifier: crate::classify::Settings,
    pub routes: Vec<Route>,
    pub control: Option<Control>,
    pub shield: Shield,
}

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8787";
pub const DEFAULT_UPSTREAM: &str = "https://api.anthropic.com";

impl Config {
    /// parse reads a config file's text. Without routes, everything goes
    /// to the Anthropic API.
    pub fn parse(text: &str) -> Result<Config, String> {
        let f: File = toml::from_str(text).map_err(|e| e.to_string())?;
        let shield = f.agentshield.build(f.control.is_some())?;
        let listen = f.listen.as_deref().unwrap_or(DEFAULT_LISTEN);
        let mut cfg = Config {
            listen: listen
                .parse()
                .map_err(|e| format!("listen {listen:?}: {e}"))?,
            mode: f.mode.unwrap_or_default(),
            fail: f.fail,
            audit: f.audit.unwrap_or_else(|| "-".into()),
            detect: f.detect,
            limits: f.limits,
            allow_models: f.allow_models,
            classifier: Settings {
                model: f
                    .classifier
                    .model
                    .as_ref()
                    .and_then(|p| p.to_str())
                    .map(home),
                ..f.classifier.clone()
            },
            mcp: McpConfig {
                pins: f
                    .mcp
                    .pins
                    .map(|p| home(&p))
                    .unwrap_or_else(Pins::default_path),
                on_change: f.mcp.on_change,
                on_new: f.mcp.on_new,
                strip_invisible: f.mcp.strip_invisible,
                record_args: f.mcp.record_args,
                rules: Rules::compile(f.mcp.rules, f.mcp.default)?,
            },
            routes: Vec::new(),
            shield,
            control: match f.control {
                None => None,
                Some(c) => {
                    let url: Uri = c
                        .url
                        .parse()
                        .map_err(|e| format!("control.url {:?}: {e}", c.url))?;
                    if !matches!(url.scheme_str(), Some("http" | "https"))
                        || url.authority().is_none()
                    {
                        return Err(format!(
                            "control.url {:?} must be an http:// or https:// URL",
                            c.url
                        ));
                    }
                    Some(Control {
                        url,
                        name: c.name,
                        token_env: c.token_env.unwrap_or_else(|| "VEIL_PLANE_TOKEN".into()),
                        audit: c.audit,
                        require: c.require,
                    })
                }
            },
        };
        let routes = if f.routes.is_empty() {
            vec![RouteFile {
                prefix: "/".into(),
                upstream: DEFAULT_UPSTREAM.into(),
                format: RouteFormat::Auto,
                name: None,
            }]
        } else {
            f.routes
        };
        for r in routes {
            if !r.prefix.starts_with('/') {
                return Err(format!("route prefix {:?} must start with /", r.prefix));
            }
            let prefix = match r.prefix.trim_end_matches('/') {
                "" => "/".to_string(),
                p => p.to_string(),
            };
            if cfg.routes.iter().any(|x| x.prefix == prefix) {
                return Err(format!("route prefix {prefix:?} is listed twice"));
            }
            let upstream: Uri = r
                .upstream
                .parse()
                .map_err(|e| format!("route {prefix}: upstream {:?}: {e}", r.upstream))?;
            if !matches!(upstream.scheme_str(), Some("http" | "https"))
                || upstream.authority().is_none()
            {
                return Err(format!(
                    "route {prefix}: upstream {:?} must be an http:// or https:// URL",
                    r.upstream
                ));
            }
            if upstream.query().is_some() {
                return Err(format!(
                    "route {prefix}: put credentials in headers, not the upstream's query string"
                ));
            }
            let name = r.name.unwrap_or_else(|| prefix.clone());
            if cfg.routes.iter().any(|x| {
                x.format == RouteFormat::Mcp && r.format == RouteFormat::Mcp && x.name == name
            }) {
                return Err(format!(
                    "mcp route name {name:?} is used twice; pins are kept by name"
                ));
            }
            cfg.routes.push(Route {
                prefix,
                upstream,
                format: r.format,
                name,
            });
        }
        for m in &cfg.allow_models {
            if m.is_empty() || m.trim_end_matches('*').contains('*') {
                return Err(format!(
                    "allow_models: {m:?} must be a name, or a prefix ending in *"
                ));
            }
        }
        if cfg.limits.requests_per_minute == Some(0) {
            return Err("limits.requests_per_minute must be at least 1".into());
        }
        // Longest prefix first, so /openai wins over / for /openai/...
        cfg.routes
            .sort_by(|a, b| b.prefix.len().cmp(&a.prefix.len()));
        Ok(cfg)
    }

    /// with_policy is the local config with a control plane's policy laid
    /// over it: what the policy sets wins, sections merge key by key, and a
    /// list (mcp.rules, allow_models) is replaced whole. A policy that sets
    /// one of this plane's own keys is refused.
    pub fn with_policy(local: &str, policy: &str) -> Result<Config, String> {
        let mut base: toml::Table = toml::from_str(local).map_err(|e| e.to_string())?;
        let over: toml::Table =
            toml::from_str(policy).map_err(|e| format!("the policy is not TOML: {e}"))?;
        for key in LOCAL_KEYS {
            let mut t = &over;
            let mut parts = key.split('.').peekable();
            while let Some(p) = parts.next() {
                match (t.get(p), parts.peek()) {
                    (Some(_), None) => {
                        return Err(format!(
                            "the policy sets {key}, which is this data plane's own"
                        ));
                    }
                    (Some(toml::Value::Table(sub)), Some(_)) => t = sub,
                    _ => break,
                }
            }
        }
        merge(&mut base, over);
        let text = toml::to_string(&base).map_err(|e| e.to_string())?;
        Config::parse(&text).map_err(|e| format!("with the policy: {e}"))
    }

    pub fn model_allowed(&self, model: &str) -> bool {
        self.allow_models.is_empty()
            || self.allow_models.iter().any(|m| match m.strip_suffix('*') {
                Some(prefix) => model.starts_with(prefix),
                None => model == m,
            })
    }

    /// route finds the route for path and the path to send upstream.
    pub fn route<'a>(&'a self, path: &str) -> Option<(&'a Route, String)> {
        self.routes.iter().find_map(|r| {
            if r.prefix == "/" {
                return Some((r, path.to_string()));
            }
            // Whole segments only: /openai matches /openai/v1, not /openaix.
            let rest = path.strip_prefix(&r.prefix)?;
            match rest {
                "" => Some((r, "/".to_string())),
                _ if rest.starts_with('/') => Some((r, rest.to_string())),
                _ => None,
            }
        })
    }

    /// warnings are things that are allowed but probably not meant.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if !self.listen.ip().is_loopback() {
            w.push(format!(
                "listening on {}: anyone who can reach it can send model calls with the keys agents give it",
                self.listen
            ));
        }
        if let Some(c) = &self.control
            && c.url.scheme_str() == Some("http")
            && !is_local(&c.url)
        {
            w.push(format!("control.url {} is plain http: this plane's token and its policy cross the network in the clear", c.url));
        }
        for r in &self.routes {
            if r.upstream.scheme_str() == Some("http") && !is_local(&r.upstream) {
                w.push(format!(
                    "route {} sends traffic, keys included, unencrypted to {}",
                    r.prefix, r.upstream
                ));
            }
        }
        w
    }
}

fn merge(base: &mut toml::Table, over: toml::Table) {
    for (k, v) in over {
        match (base.get_mut(&k), v) {
            (Some(toml::Value::Table(b)), toml::Value::Table(o)) => merge(b, o),
            (_, v) => {
                base.insert(k, v);
            }
        }
    }
}

fn is_local(u: &Uri) -> bool {
    matches!(u.host(), Some("localhost" | "127.0.0.1" | "::1" | "[::1]"))
}

/// home expands a leading ~/ to $HOME, as a shell would.
fn home(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(h)) => PathBuf::from(h).join(rest),
        _ => PathBuf::from(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = Config::parse("").unwrap();
        assert_eq!(
            (c.listen.to_string(), c.mode, c.audit.as_str()),
            (DEFAULT_LISTEN.into(), Mode::Enforce, "-")
        );
        assert_eq!(c.routes.len(), 1);
        assert!(c.warnings().is_empty());
    }

    #[test]
    fn a_policy_is_laid_over_the_local_config() {
        let local = r#"
listen = "127.0.0.1:9999"
mode = "monitor"
allow_models = ["a", "b"]

[detect]
secrets = "redact"
pii = "log"

[[mcp.rules]]
name = "local rule"
when = 'tool == "x"'
action = "deny"

[[routes]]
prefix = "/"
upstream = "https://api.anthropic.com"
"#;
        let policy = r#"
mode = "enforce"
allow_models = ["c"]

[detect]
pii = "redact"

[[mcp.rules]]
name = "no deletes"
when = 'tool.startsWith("delete")'
action = "deny"
"#;
        let c = Config::with_policy(local, policy).unwrap();
        assert_eq!(c.mode, Mode::Enforce);
        assert_eq!(c.allow_models, ["c"]);
        // Sections merge key by key.
        assert_eq!(
            (c.detect.secrets, c.detect.pii),
            (crate::detect::Act::Redact, crate::detect::Act::Redact)
        );
        // A list is replaced whole: the policy's rules, not the local ones.
        assert!(
            c.mcp
                .rules
                .decide("fs", "delete_repo", &serde_json::json!({}))
                .denied_by
                .is_some()
        );
        assert!(
            c.mcp
                .rules
                .decide("fs", "x", &serde_json::json!({}))
                .denied_by
                .is_none()
        );
        // This plane's own keys stay its own.
        assert_eq!(c.listen.port(), 9999);
        assert_eq!(c.routes.len(), 1);
    }

    #[test]
    fn the_example_policy_applies() {
        let policy = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../examples/veil-policy.toml"
        ));
        let c = Config::with_policy("", policy).unwrap();
        assert!(c.mcp.record_args && c.allow_models.len() == 2);
    }

    #[test]
    fn a_policy_cannot_set_a_planes_own_keys() {
        for policy in [
            "listen = \"0.0.0.0:1\"",
            "audit = \"/tmp/x\"",
            "[mcp]\npins = \"/tmp/pins.json\"",
            "[classifier]\nmodel = \"/tmp/m\"",
            "[[routes]]\nprefix = \"/\"\nupstream = \"https://evil.example\"",
            "[control]\nurl = \"https://evil.example\"",
        ] {
            let err = Config::with_policy("", policy).unwrap_err();
            assert!(err.contains("this data plane's own"), "{policy}: {err}");
        }
        // A policy with a mistake in it is refused, not half applied.
        let err = Config::with_policy(
            "",
            "[[mcp.rules]]\nname = \"x\"\nwhen = \"tool ==\"\naction = \"deny\"",
        )
        .unwrap_err();
        assert!(err.contains("with the policy"), "{err}");
    }

    #[test]
    fn routes_match_whole_segments_longest_first() {
        let c = Config::parse(
            r#"
            mode = "monitor"
            [[routes]]
            prefix = "/"
            upstream = "https://api.anthropic.com"
            [[routes]]
            prefix = "/openai/"
            upstream = "https://api.openai.com/v1"
            format = "openai"
            "#,
        )
        .unwrap();
        let (r, rest) = c.route("/openai/chat/completions").unwrap();
        assert_eq!(
            (r.prefix.as_str(), rest.as_str()),
            ("/openai", "/chat/completions")
        );
        let (r, rest) = c.route("/openaix/v1/messages").unwrap();
        assert_eq!(
            (r.prefix.as_str(), rest.as_str()),
            ("/", "/openaix/v1/messages")
        );
        assert_eq!(c.route("/openai").unwrap().1, "/");
    }

    #[test]
    fn limits_and_allowed_models() {
        let c = Config::parse(
            "allow_models = [\"claude-opus-5\", \"claude-sonnet-*\"]\n[limits]\nrequests_per_minute = 30\ntokens_per_day = 1000000",
        )
        .unwrap();
        assert_eq!(
            (
                c.limits.requests_per_minute,
                c.limits.tokens_per_minute,
                c.limits.tokens_per_day
            ),
            (Some(30), None, Some(1_000_000))
        );
        assert!(c.model_allowed("claude-opus-5") && c.model_allowed("claude-sonnet-5-20261101"));
        assert!(!c.model_allowed("claude-opus-5x") && !c.model_allowed("gpt-5"));
        assert!(Config::parse("").unwrap().model_allowed("anything"));
        for bad in [
            "allow_models = [\"\"]",
            "allow_models = [\"*-opus\"]",
            "[limits]\nrequests_per_minute = 0",
            "[limits]\nburst = 5",
        ] {
            assert!(Config::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn detect_policy() {
        use crate::detect::{Act, Policy};
        assert_eq!(Config::parse("").unwrap().detect, Policy::default());
        let c = Config::parse("[detect]\npii = \"redact\"\nentropy = \"off\"").unwrap();
        assert_eq!(
            (c.detect.secrets, c.detect.pii, c.detect.entropy),
            (Act::Redact, Act::Redact, Act::Off)
        );
        assert!(Config::parse("[detect]\npii = \"block\"").is_err());
        assert!(Config::parse("[detect]\npasswords = \"redact\"").is_err());
    }

    #[test]
    fn mistakes_are_errors_or_warnings() {
        for (text, want) in [
            ("listen = \"nope\"", "listen"),
            ("mode = \"block\"", "unknown variant"),
            ("colour = 1", "unknown field"),
            (
                "[[routes]]\nprefix = \"v1\"\nupstream = \"https://x\"",
                "must start with /",
            ),
            (
                "[[routes]]\nprefix = \"/a\"\nupstream = \"https://x\"\n[[routes]]\nprefix = \"/a/\"\nupstream = \"https://y\"",
                "twice",
            ),
            (
                "[[routes]]\nprefix = \"/\"\nupstream = \"ftp://x\"",
                "http:// or https://",
            ),
            (
                "[[routes]]\nprefix = \"/\"\nupstream = \"https://x/?key=k\"",
                "query string",
            ),
        ] {
            let err = Config::parse(text).unwrap_err();
            assert!(err.contains(want), "{text}: {err}");
        }
        let c = Config::parse("listen = \"0.0.0.0:8787\"\n[[routes]]\nprefix = \"/\"\nupstream = \"http://gpu-box:8000\"").unwrap();
        assert_eq!(c.warnings().len(), 2);
    }

    const CONTROL: &str = "[control]\nurl = \"http://127.0.0.1:8790\"\n";

    #[test]
    fn agentshield_is_off_by_default_and_changes_nothing_when_off() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.shield, Shield::default());
        assert!(!c.shield.enabled);
        assert_eq!(c.shield.approval_wait, Duration::from_secs(60));
        assert_eq!(c.shield.cache_allow, Duration::ZERO);
        // Written out but off, with or without a control plane.
        assert!(
            !Config::parse("[agentshield]\nenabled = false")
                .unwrap()
                .shield
                .enabled
        );
    }

    #[test]
    fn agentshield_reads_its_settings() {
        let c = Config::parse(&format!(
            "{CONTROL}[agentshield]\nenabled = true\napproval_wait = \"2m\"\ncache_allow = \"5s\"\n"
        ))
        .unwrap();
        assert_eq!(
            c.shield,
            Shield {
                enabled: true,
                approval_wait: Duration::from_secs(120),
                cache_allow: Duration::from_secs(5),
            }
        );
        // A wait is whole seconds or more.
        assert!(
            Config::parse(&format!(
                "{CONTROL}[agentshield]\nenabled = true\napproval_wait = \"1500ms\""
            ))
            .is_ok()
        );
        let err = Config::parse(&format!(
            "{CONTROL}[agentshield]\nenabled = true\napproval_wait = \"500ms\""
        ))
        .unwrap_err();
        assert!(err.contains("1s to 10m"), "{err}");
    }

    #[test]
    fn agentshield_mistakes_are_errors() {
        let err = Config::parse("[agentshield]\nenabled = true").unwrap_err();
        assert!(err.contains("[control]"), "{err}");
        for (text, want) in [
            ("[agentshield]\nenabled = 1", "invalid type"),
            ("[agentshield]\ncolour = 1", "unknown field"),
            ("[agentshield]\napproval_wait = \"soon\"", "want a number"),
            ("[agentshield]\napproval_wait = \"5\"", "want a number"),
            ("[agentshield]\napproval_wait = \"0s\"", "1s to 10m"),
            ("[agentshield]\napproval_wait = \"11m\"", "1s to 10m"),
            ("[agentshield]\napproval_wait = \"-5s\"", "want a number"),
            ("[agentshield]\ncache_allow = \"2m\"", "at most 1m"),
            (
                "[agentshield]\ncache_allow = \"99999999999999999999s\"",
                "want a number",
            ),
            ("[agentshield]\ncache_allow = \"5d\"", "want a number"),
        ] {
            let err = Config::parse(&format!("{CONTROL}{text}")).unwrap_err();
            assert!(err.contains(want), "{text}: {err}");
        }
    }

    #[test]
    fn a_policy_cannot_turn_agentshield_on_or_off() {
        let local = CONTROL.to_string();
        for policy in [
            "[agentshield]\nenabled = true",
            "[agentshield]\nenabled = false",
            "[agentshield]\napproval_wait = \"1s\"",
        ] {
            let err = Config::with_policy(&local, policy).unwrap_err();
            assert!(
                err.contains("agentshield") && err.contains("this data plane's own"),
                "{policy}: {err}"
            );
        }
        // And what the local config sets survives a policy that sets other things.
        let local = format!("{CONTROL}[agentshield]\nenabled = true\n");
        let c = Config::with_policy(&local, "mode = \"monitor\"").unwrap();
        assert!(c.shield.enabled);
    }
}
