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

use hyper::Uri;
use serde::{Deserialize, Serialize};

use crate::detect::Policy;
use crate::inspect::Format;
use crate::limits::Limits;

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
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    listen: Option<String>,
    mode: Option<Mode>,
    audit: Option<String>,
    #[serde(default)]
    detect: Policy,
    #[serde(default)]
    limits: Limits,
    #[serde(default)]
    allow_models: Vec<String>,
    #[serde(default)]
    routes: Vec<RouteFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteFile {
    prefix: String,
    upstream: String,
    #[serde(default)]
    format: RouteFormat,
}

#[derive(Clone, Debug)]
pub struct Route {
    pub prefix: String,
    pub upstream: Uri,
    pub format: RouteFormat,
}

impl Route {
    /// The format of a request to path on this route.
    pub fn format_for(&self, path: &str) -> Option<Format> {
        match self.format {
            RouteFormat::Anthropic => Some(Format::Anthropic),
            RouteFormat::Openai => Some(Format::Openai),
            RouteFormat::Auto => Format::detect(path),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub mode: Mode,
    pub audit: String,
    /// What to do with each category of finding, in requests and answers.
    pub detect: Policy,
    /// Per API key, across all routes.
    pub limits: Limits,
    /// Models a request may name: exact, or a prefix ending in *. Empty
    /// allows any.
    pub allow_models: Vec<String>,
    pub routes: Vec<Route>,
}

pub const DEFAULT_LISTEN: &str = "127.0.0.1:8787";
pub const DEFAULT_UPSTREAM: &str = "https://api.anthropic.com";

impl Config {
    /// parse reads a config file's text. Without routes, everything goes
    /// to the Anthropic API.
    pub fn parse(text: &str) -> Result<Config, String> {
        let f: File = toml::from_str(text).map_err(|e| e.to_string())?;
        let listen = f.listen.as_deref().unwrap_or(DEFAULT_LISTEN);
        let mut cfg = Config {
            listen: listen
                .parse()
                .map_err(|e| format!("listen {listen:?}: {e}"))?,
            mode: f.mode.unwrap_or_default(),
            audit: f.audit.unwrap_or_else(|| "-".into()),
            detect: f.detect,
            limits: f.limits,
            allow_models: f.allow_models,
            routes: Vec::new(),
        };
        let routes = if f.routes.is_empty() {
            vec![RouteFile {
                prefix: "/".into(),
                upstream: DEFAULT_UPSTREAM.into(),
                format: RouteFormat::Auto,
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
            cfg.routes.push(Route {
                prefix,
                upstream,
                format: r.format,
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

fn is_local(u: &Uri) -> bool {
    matches!(u.host(), Some("localhost" | "127.0.0.1" | "::1" | "[::1]"))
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
}
