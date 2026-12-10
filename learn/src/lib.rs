//! VEIL Shield in one file.
//!
//! An agent sends its model calls here instead of to the model API. VEIL
//! reads each request, replaces anything that looks like a secret with a
//! marker, forwards the cleaned request, and streams the answer back
//! untouched. That is the whole idea of an AI firewall: be in the path, look
//! at everything, change what must not get through.
//!
//! Secrets are looked for in the decoded JSON strings, not the raw bytes:
//! in the raw text a key can hide behind an escape (\u0041KIA...), and a key
//! on its own line sits right after the two characters `\n`.
//!
//! What this version leaves out, on purpose, is the rest of the roadmap: it
//! never looks at the answer, and it has one rule and no policy.

use std::convert::Infallible;
use std::error::Error;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use regex::{NoExpand, Regex};
use tokio::net::TcpListener;

/// Requests bigger than this are refused, so one call cannot exhaust memory.
pub const MAX_BODY: usize = 10 << 20;

type Body = BoxBody<Bytes, hyper::Error>;
type Upstream = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

struct Pattern {
    name: &'static str,
    re: Regex,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    [
        ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("github_token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        ("anthropic_key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
        ("openai_key", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}"),
        // The whole block, up to its END line or the end of the text: the
        // key is the base64 after BEGIN, not the BEGIN line itself.
        (
            "private_key",
            r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\z)",
        ),
    ]
    .into_iter()
    .map(|(name, re)| Pattern {
        name,
        re: Regex::new(re).expect("pattern compiles"),
    })
    .collect()
});

/// Replaces every secret in text with [REDACTED:kind] and names what it found.
pub fn redact(text: &str) -> (String, Vec<&'static str>) {
    let mut out = text.to_string();
    let mut found = Vec::new();
    for p in PATTERNS.iter() {
        let n = p.re.find_iter(&out).count();
        if n > 0 {
            let marker = format!("[REDACTED:{}]", p.name);
            out = p.re.replace_all(&out, NoExpand(&marker)).into_owned();
            found.extend(std::iter::repeat_n(p.name, n));
        }
    }
    (out, found)
}

/// Redacts a request body. A JSON body is scanned string by string after
/// decoding and written back out only if something changed, so a clean
/// request goes upstream byte for byte as it came. Anything else is
/// scanned as plain text.
pub fn redact_body(body: &str) -> (String, Vec<&'static str>) {
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(body) else {
        return redact(body);
    };
    let mut found = Vec::new();
    redact_value(&mut value, &mut found);
    if found.is_empty() {
        return (body.to_string(), found);
    }
    (value.to_string(), found)
}

fn redact_value(value: &mut serde_json::Value, found: &mut Vec<&'static str>) {
    use serde_json::Value;
    match value {
        Value::String(s) => {
            let (clean, f) = redact(s);
            if !f.is_empty() {
                *s = clean;
                found.extend(f);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| redact_value(v, found)),
        Value::Object(map) => {
            // Keys can carry secrets too, so the object is rebuilt.
            let entries = std::mem::take(map);
            for (key, mut v) in entries {
                let (key, f) = redact(&key);
                found.extend(f);
                redact_value(&mut v, found);
                map.insert(key, v);
            }
        }
        _ => {}
    }
}

/// The proxy: where requests go, and the client that takes them there.
pub struct Proxy {
    upstream: Uri,
    client: Upstream,
}

impl Proxy {
    /// upstream is the model API, such as https://api.anthropic.com.
    pub fn new(upstream: &str) -> Result<Arc<Self>, Box<dyn Error>> {
        let upstream: Uri = upstream.parse()?;
        if !matches!(upstream.scheme_str(), Some("http" | "https"))
            || upstream.authority().is_none()
        {
            return Err(format!("upstream {upstream} must be an http:// or https:// URL").into());
        }
        let tls = hyper_rustls::HttpsConnectorBuilder::new()
            .with_webpki_roots()
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Arc::new(Proxy {
            upstream,
            client: Client::builder(TokioExecutor::new()).build(tls),
        }))
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        match self.forward(req).await {
            Ok(resp) => resp,
            Err((status, msg)) => {
                eprintln!("veil: {status}: {msg}");
                let body = Full::new(Bytes::from(format!("veil: {msg}\n")))
                    .map_err(|never| match never {})
                    .boxed();
                Response::builder()
                    .status(status)
                    .body(body)
                    .expect("static response")
            }
        }
    }

    async fn forward(
        &self,
        req: Request<Incoming>,
    ) -> Result<Response<Body>, (StatusCode, String)> {
        let (mut parts, body) = req.into_parts();

        // The whole body is read before anything is sent: a secret split
        // across two network reads is still one secret.
        let raw = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|e| {
                (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("cannot read the request body: {e}"),
                )
            })?
            .to_bytes();
        // Bytes that are not text cannot be scanned, so they are not sent.
        let text = std::str::from_utf8(&raw).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "the request body is not UTF-8 text".to_string(),
            )
        })?;
        let (clean, found) = redact_body(text);
        if !found.is_empty() {
            eprintln!(
                "veil: redacted {} secret(s) from {} {}: {}",
                found.len(),
                parts.method,
                parts.uri.path(),
                found.join(", ")
            );
        }

        parts.uri = self.target(&parts.uri)?;
        strip_hop_by_hop(&mut parts.headers);
        parts.headers.remove(header::HOST); // the client sets it from the new URI
        parts.headers.remove(header::CONTENT_LENGTH); // the body changed size
        parts.headers.append(header::VIA, VIA);

        let resp = self
            .client
            .request(Request::from_parts(parts, Full::new(Bytes::from(clean))))
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_GATEWAY,
                    format!("the upstream did not answer: {e}"),
                )
            })?;

        // The answer streams through chunk by chunk, so a streamed model
        // reply reaches the agent as it is written.
        let (mut rparts, rbody) = resp.into_parts();
        strip_hop_by_hop(&mut rparts.headers);
        rparts.headers.append(header::VIA, VIA);
        Ok(Response::from_parts(rparts, rbody.boxed()))
    }

    /// target puts the request's path under the upstream's own path, so an
    /// upstream like http://host/v1 keeps its /v1.
    fn target(&self, uri: &Uri) -> Result<Uri, (StatusCode, String)> {
        let base = self.upstream.path().trim_end_matches('/');
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        let scheme = self.upstream.scheme_str().unwrap_or("https");
        let authority = self.upstream.authority().map_or("", |a| a.as_str());
        format!("{scheme}://{authority}{base}{path}")
            .parse()
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("bad request path: {e}")))
    }
}

/// Hop-by-hop headers describe one connection, not the message, so a proxy
/// must not pass them on. Connection can name more of them.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

/// serve accepts connections until the listener fails.
pub async fn serve(listener: TcpListener, proxy: Arc<Proxy>) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req| {
                let proxy = proxy.clone();
                async move { Ok::<_, Infallible>(proxy.handle(req).await) }
            });
            // A client that sends its headers a byte a minute is dropped.
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(stream), svc);
            if let Err(e) = conn.await {
                eprintln!("veil: connection: {e}");
            }
        });
    }
}

/// A proxy names itself in Via on what it forwards (RFC 9110), so either
/// side can tell the message went through VEIL.
const VIA: HeaderValue = HeaderValue::from_static("1.1 veil");

#[cfg(test)]
mod tests {
    use super::*;

    // Built at run time so this file does not look like it leaks keys.
    fn aws() -> String {
        format!("AKIA{}", "IOSFODNN7EXAMPLE")
    }
    fn gh() -> String {
        format!("ghp_{}", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
    }

    #[test]
    fn redacts_each_kind_and_counts_them() {
        let text = format!(
            r#"{{"content":"key {} and {} and again {}"}}"#,
            aws(),
            gh(),
            aws()
        );
        let (out, found) = redact(&text);
        assert_eq!(
            out,
            r#"{"content":"key [REDACTED:aws_access_key] and [REDACTED:github_token] and again [REDACTED:aws_access_key]"}"#
        );
        assert_eq!(found, ["aws_access_key", "aws_access_key", "github_token"]);
    }

    #[test]
    fn markers_are_literal_and_near_misses_pass() {
        // A $ in the marker must not be read as a regex group.
        let (out, _) = redact(&format!("{}$1", aws()));
        assert_eq!(out, "[REDACTED:aws_access_key]$1");
        for benign in [
            "AKIA too short",
            "ghp_short",
            "sk-ant-",
            "the BEGIN of a key",
        ] {
            assert_eq!(redact(benign), (benign.to_string(), vec![]), "{benign}");
        }
    }

    #[test]
    fn json_escapes_and_line_breaks_do_not_hide_a_key() {
        let escaped = format!(r#"{{"content":"\u0041KIA{}"}}"#, &aws()[4..]);
        let own_line = format!(r#"{{"content":"config:\n{}\n"}}"#, aws());
        for body in [escaped, own_line] {
            let (out, found) = redact_body(&body);
            assert_eq!(found, ["aws_access_key"], "{body}");
            assert!(!out.contains(&aws()[4..]), "{out}");
        }
    }

    #[test]
    fn the_whole_private_key_is_redacted() {
        // As it arrives inside a JSON string: line breaks escaped as \n.
        let pem = r"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAs3cr3t\n-----END RSA PRIVATE KEY-----";
        let body = format!(
            r#"{{"a":"before {pem} after","b":"-----BEGIN PRIVATE KEY-----\nMIIEtruncated"}}"#
        );
        let (out, found) = redact_body(&body);
        assert_eq!(
            out,
            r#"{"a":"before [REDACTED:private_key] after","b":"[REDACTED:private_key]"}"#
        );
        assert_eq!(found, ["private_key", "private_key"]);
        // Not JSON: scanned as text, and a block with no END line is cut to
        // the end of the body, so too much is redacted, never too little.
        let (out, _) = redact_body("key:\n-----BEGIN PRIVATE KEY-----\nMIIE\nrest of the mail");
        assert_eq!(out, "key:\n[REDACTED:private_key]");
    }

    #[test]
    fn a_clean_body_is_forwarded_as_it_came() {
        let body = "{ \"z\": 1,\n  \"a\": \"caf\\u00e9\" }";
        assert_eq!(redact_body(body), (body.to_string(), vec![]));
        // When something is redacted, key order survives the rewrite.
        let body = format!(r#"{{"z":"{}","a":1}}"#, aws());
        assert_eq!(
            redact_body(&body).0,
            r#"{"z":"[REDACTED:aws_access_key]","a":1}"#
        );
        // A secret used as a key is found too.
        assert_eq!(
            redact_body(&format!(r#"{{"{}":1}}"#, aws())).0,
            r#"{"[REDACTED:aws_access_key]":1}"#
        );
    }

    #[test]
    fn target_keeps_the_upstream_path() {
        let p = Proxy::new("http://127.0.0.1:9/v1/").unwrap();
        let t = p.target(&"/chat/completions?x=1".parse().unwrap()).unwrap();
        assert_eq!(t.to_string(), "http://127.0.0.1:9/v1/chat/completions?x=1");
        assert!(Proxy::new("ftp://x").is_err() && Proxy::new("/just/a/path").is_err());
    }
}
