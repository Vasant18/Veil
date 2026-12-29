//! The proxy: route, inspect, forward, watch the answer, audit.

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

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
use hyper_util::server::graceful::GracefulShutdown;
use serde_json::Value;
use tokio::net::TcpListener;

use crate::answer::{Summary, Watched, Watcher};
use crate::audit::{Action, Audit, Record, now_ms};
use crate::classify::Classifier;
use crate::config::{Config, Fail as FailMode, Mode, Route, RouteFormat};
use crate::detect::Act;
use crate::inspect::{self, Inspection};
use crate::limits::{self, Limiter, Verdict};
use crate::mcp::{Call, Guard, Out};
use crate::mcp_http::{self, EventBody, Events};
use crate::rewrite::{self, MAX_REPLY, Rewritten};
use crate::shield::Shield;

/// Requests bigger than this are refused, so one call cannot exhaust memory.
pub const MAX_BODY: usize = 10 << 20;
const FAILED: &str = "VEIL failed while checking this request";

/// How long in-flight answers get to finish after a shutdown signal.
pub const DRAIN: Duration = Duration::from_secs(30);

type Body = BoxBody<Bytes, hyper::Error>;
pub(crate) type Upstream = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;

/// upstream_client is the HTTP client VEIL uses for everything it calls.
pub(crate) fn upstream_client() -> Upstream {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_connect_timeout(Some(Duration::from_secs(10)));
    let tls = hyper_rustls::HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .wrap_connector(http);
    Client::builder(TokioExecutor::new()).build(tls)
}

/// A proxy names itself in Via on what it forwards (RFC 9110).
const VIA: HeaderValue = HeaderValue::from_static("1.1 veil");
const REQUEST_ID: HeaderName = HeaderName::from_static("x-veil-request-id");

pub struct Proxy {
    /// What a request is checked against. A new policy replaces it whole;
    /// a request in flight keeps the one it started with.
    live: RwLock<Arc<Live>>,
    client: Upstream,
    audit: Audit,
    limiter: Arc<Limiter>,
    /// The classifier as loaded, which each policy's settings retune.
    classifier: Option<Arc<Classifier>>,
    /// AgentShield, when this plane asks a control plane about tool calls.
    shield: Option<Arc<Shield>>,
}

struct Live {
    cfg: Config,
    /// The guard of each MCP route, by prefix.
    mcp: HashMap<String, Arc<Guard>>,
    classifier: Option<Arc<Classifier>>,
}

impl Live {
    fn new(
        cfg: Config,
        audit: &Audit,
        classifier: Option<Arc<Classifier>>,
        shield: Option<Arc<Shield>>,
    ) -> Live {
        let mcp = cfg
            .routes
            .iter()
            .filter(|r| r.format == RouteFormat::Mcp)
            .map(|r| {
                let g = Guard::new(
                    &r.name,
                    "http",
                    cfg.mcp.clone(),
                    cfg.detect,
                    cfg.mode,
                    audit.clone(),
                )
                .with_classifier(classifier.clone())
                .with_shield(shield.clone())
                .fail_open(cfg.fail == FailMode::Open);
                (r.prefix.clone(), Arc::new(g))
            })
            .collect();
        Live {
            cfg,
            mcp,
            classifier,
        }
    }
}

/// Fail is a request VEIL answers itself.
struct Fail {
    status: StatusCode,
    msg: String,
    /// What VEIL did, when it is more than passing on an upstream failure.
    action: Option<Action>,
    retry_after: Option<Duration>,
}

fn refuse(status: StatusCode, msg: impl Into<String>) -> Fail {
    Fail {
        status,
        msg: msg.into(),
        action: Some(Action::Refused),
        retry_after: None,
    }
}

impl Proxy {
    pub fn new(cfg: Config, audit: Audit) -> Arc<Proxy> {
        Proxy::with_classifier(cfg, audit, None)
    }

    /// with_classifier is a proxy whose prompt-injection classifier reads
    /// requests and MCP traffic, in the parts it is set to.
    pub fn with_classifier(
        cfg: Config,
        audit: Audit,
        classifier: Option<Arc<Classifier>>,
    ) -> Arc<Proxy> {
        Proxy::with_shield(cfg, audit, classifier, None)
    }

    /// with_shield is a proxy whose MCP routes ask a control plane about each
    /// tool call (AgentShield), as the agent whose token comes in the
    /// Veil-Agent-Token header.
    pub fn with_shield(
        cfg: Config,
        audit: Audit,
        classifier: Option<Arc<Classifier>>,
        shield: Option<Arc<Shield>>,
    ) -> Arc<Proxy> {
        Arc::new(Proxy {
            limiter: Limiter::new(cfg.limits),
            live: RwLock::new(Arc::new(Live::new(
                cfg,
                &audit,
                classifier.clone(),
                shield.clone(),
            ))),
            shield,
            classifier,
            client: upstream_client(),
            audit,
        })
    }

    /// apply puts a new config in force for every request from now on: a
    /// policy from the control plane, laid over the local config. What each
    /// key has used still counts against the new limits.
    pub fn apply(&self, cfg: Config) {
        let classifier = self
            .classifier
            .as_ref()
            .map(|c| c.with_settings(cfg.classifier.clone()));
        self.limiter.set_limits(cfg.limits);
        let live = Arc::new(Live::new(cfg, &self.audit, classifier, self.shield.clone()));
        *self.live.write().unwrap() = live;
    }

    fn live(&self) -> Arc<Live> {
        self.live.read().unwrap().clone()
    }

    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        let live = self.live();
        if let Some((route, path)) = live.cfg.route(req.uri().path())
            && let Some(guard) = live.mcp.get(&route.prefix)
        {
            return self.handle_mcp(req, route, &path, guard.clone()).await;
        }
        let start = Instant::now();
        let mut rec = Record {
            ts_ms: now_ms(),
            id: uuid::Uuid::now_v7().to_string(),
            route: None,
            format: None,
            method: req.method().to_string(),
            // Never the query string: keys are sometimes passed in it.
            path: req.uri().path().to_string(),
            mode: live.cfg.mode,
            key: "none".into(),
            action: Action::Forwarded,
            model: None,
            stream: false,
            tools_offered: 0,
            findings: Vec::new(),
            status: None,
            answer: None,
            upstream_ms: None,
            duration_ms: 0,
            note: None,
            audit_dropped: 0,
        };
        let id = HeaderValue::from_str(&rec.id).expect("a uuid is a valid header value");
        match self.forward(&live, req, &mut rec, start).await {
            Ok(mut resp) => {
                resp.headers_mut().insert(REQUEST_ID, id);
                resp
            }
            Err(f) => {
                if let Some(a) = f.action {
                    rec.action = a;
                }
                rec.status = Some(f.status.as_u16());
                rec.note = Some(f.msg.clone());
                rec.duration_ms = start.elapsed().as_millis() as u64;
                self.audit.log(rec);
                eprintln!("veil: {}: {}", f.status, crate::visible::escape(&f.msg));
                // Shaped so both the Anthropic and the OpenAI SDKs can read it.
                let kind = match f.action {
                    Some(Action::Limited) => "veil_rate_limited",
                    Some(_) => "veil_refused",
                    None => "veil_upstream_error",
                };
                let body = serde_json::json!({"type": "error", "error": {"type": kind, "message": format!("veil: {}", f.msg)}});
                let mut resp = Response::new(
                    Full::new(Bytes::from(body.to_string()))
                        .map_err(|never| match never {})
                        .boxed(),
                );
                *resp.status_mut() = f.status;
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                resp.headers_mut().insert(REQUEST_ID, id);
                if let Some(wait) = f.retry_after {
                    // Whole seconds, rounded up, so a client never retries early.
                    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                    resp.headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from(secs.max(1)));
                }
                resp
            }
        }
    }

    async fn forward(
        &self,
        live: &Live,
        req: Request<Incoming>,
        rec: &mut Record,
        start: Instant,
    ) -> Result<Response<Body>, Fail> {
        let (mut parts, body) = req.into_parts();
        let (route, path) = live
            .cfg
            .route(parts.uri.path())
            .ok_or_else(|| refuse(StatusCode::NOT_FOUND, "no route for this path"))?;
        let format = route.format_for(&path);
        rec.route = Some(route.prefix.clone());
        rec.format = format;
        let monitor = live.cfg.mode == Mode::Monitor;
        let mut would_refuse = None;
        let mut would_limit = None;

        // The key VEIL counts must be the one the upstream bills.
        let key =
            limits::query_key(parts.uri.query()).and_then(|()| limits::key_id(&parts.headers));
        match key {
            Ok(k) => rec.key = k,
            Err(msg) if monitor => {
                rec.key = "conflicting".into();
                would_refuse = Some(msg);
            }
            Err(msg) => return Err(refuse(StatusCode::BAD_REQUEST, msg)),
        }

        // Checked before the body is read: a limited key costs nothing more.
        if let Verdict::Deny { why, retry_after } = self.limiter.check(&rec.key, Instant::now()) {
            if !monitor {
                return Err(Fail {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    msg: why,
                    action: Some(Action::Limited),
                    retry_after: Some(retry_after),
                });
            }
            would_limit = Some(why);
        }

        // The whole body is read before anything is sent: a secret split
        // across two network reads is still one secret.
        let raw = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|e| {
                refuse(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "cannot read the request body (limit {} MiB): {e}",
                        MAX_BODY >> 20
                    ),
                )
            })?
            .to_bytes();

        let fail_open = live.cfg.fail == FailMode::Open;
        let encoded = parts
            .headers
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
        let content_type = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok());
        let checked = if encoded {
            Err(inspect::Refusal(
                "the request body is compressed, and VEIL reads only plain bodies".into(),
            ))
        } else {
            // A bug in a detector must not let a request through unchecked,
            // nor lose its audit record: a panic is a refusal. The classifier
            // can take a while, so this is off the async threads.
            let (body, ct) = (raw.clone(), content_type.map(str::to_string));
            let (policy, classifier) = (live.cfg.detect, live.classifier.clone());
            let open = fail_open;
            tokio::task::spawn_blocking(move || {
                inspect::inspect_with(
                    format,
                    &body,
                    ct.as_deref(),
                    &policy,
                    classifier.as_ref(),
                    open,
                )
            })
            .await
            .unwrap_or_else(|_| Err(inspect::Refusal(FAILED.into())))
        };
        let mut named: (Vec<String>, Option<u64>) = (Vec::new(), None);
        let send = match checked {
            Ok(Inspection {
                model,
                stream,
                tools_offered,
                max_tokens,
                models,
                findings,
                enforced,
            }) => {
                named = (models, max_tokens);
                rec.model = model;
                rec.stream = stream;
                rec.tools_offered = tools_offered;
                // Logged-only findings are in the record; only redacted ones
                // change the action.
                let redacting = findings.iter().any(|f| f.act == Act::Redact);
                if redacting {
                    let kinds: Vec<_> = findings
                        .iter()
                        .filter(|f| f.act == Act::Redact)
                        .map(|f| format!("{} in {:?}", f.kind, f.part))
                        .collect();
                    eprintln!(
                        "veil: {} {}: {}",
                        if monitor { "would redact" } else { "redacted" },
                        crate::visible::escape(&rec.path),
                        kinds.join(", ")
                    );
                }
                rec.findings = findings;
                rec.action = match (monitor, redacting) {
                    (_, false) => Action::Forwarded,
                    (false, true) => Action::Redacted,
                    (true, true) => Action::WouldRedact,
                };
                match (monitor, enforced) {
                    (false, Some(body)) => Bytes::from(body),
                    _ => raw,
                }
            }
            Err(inspect::Refusal(msg)) if monitor => {
                rec.action = Action::WouldRefuse;
                rec.note = Some(msg);
                raw
            }
            // VEIL could not check it, and is set to let that through.
            Err(inspect::Refusal(msg)) if fail_open => {
                eprintln!(
                    "veil: unchecked {}: {}",
                    crate::visible::escape(&rec.path),
                    crate::visible::escape(&msg)
                );
                rec.action = Action::Unchecked;
                rec.note = Some(msg);
                raw
            }
            // A detector bug is VEIL's fault, not the client's.
            Err(inspect::Refusal(msg)) if msg == FAILED => {
                return Err(refuse(StatusCode::INTERNAL_SERVER_ERROR, msg));
            }
            Err(inspect::Refusal(msg)) => return Err(refuse(StatusCode::BAD_REQUEST, msg)),
        };

        // Every model the body names must be allowed, nested ones (a batch)
        // included, and any call that sends a body must name one: what cannot
        // be told apart (a file upload, a form) is refused, not let through.
        let (models, max_tokens) = named;
        if !live.cfg.allow_models.is_empty() {
            let refused = match models.iter().find(|m| !live.cfg.model_allowed(m)) {
                Some(m) => Some(format!("model {m} is not on this VEIL's allow list")),
                None if models.is_empty()
                    && matches!(
                        parts.method,
                        hyper::Method::POST | hyper::Method::PUT | hyper::Method::PATCH
                    ) =>
                {
                    Some(
                        "the request names no model, and this VEIL allows only listed ones"
                            .to_string(),
                    )
                }
                None => None,
            };
            if let Some(msg) = refused {
                if !monitor {
                    return Err(refuse(StatusCode::FORBIDDEN, msg));
                }
                would_refuse = Some(msg);
            }
        }

        // Tokens are reserved before the call, so requests in flight count.
        let estimate = (send.len() as u64 / 3)
            .saturating_add(max_tokens.unwrap_or(4096).min(limits::MAX_ESTIMATE));
        let reservation = match self.limiter.reserve(&rec.key, estimate, Instant::now()) {
            Ok(r) => r,
            Err(Verdict::Deny { why, retry_after }) if !monitor => {
                return Err(Fail {
                    status: StatusCode::TOO_MANY_REQUESTS,
                    msg: why,
                    action: Some(Action::Limited),
                    retry_after: Some(retry_after),
                });
            }
            Err(Verdict::Deny { why, .. }) => {
                would_limit = Some(why);
                None
            }
            Err(Verdict::Allow) => None,
        };
        if let Some(msg) = would_refuse {
            rec.action = Action::WouldRefuse;
            rec.note = Some(msg);
        }
        if let Some(why) = would_limit {
            rec.action = Action::WouldLimit;
            rec.note = Some(why);
        }

        parts.uri = target(route, &path, parts.uri.query())?;
        strip_hop_by_hop(&mut parts.headers);
        // An agent's AgentShield token is for this plane and the control plane,
        // never for the provider: every route, whatever its format, drops it.
        parts.headers.remove(AGENT_TOKEN);
        parts.headers.remove(header::HOST); // the client sets it from the new URI
        parts.headers.remove(header::CONTENT_LENGTH); // the body may have changed
        // Ask for a plain answer: a compressed one could not be read.
        parts.headers.remove(header::ACCEPT_ENCODING);
        parts.headers.append(header::VIA, VIA);

        let resp = self
            .client
            .request(Request::from_parts(parts, Full::new(send)))
            .await
            .map_err(|e| Fail {
                retry_after: None,
                status: StatusCode::BAD_GATEWAY,
                msg: format!("the upstream did not answer: {e}"),
                action: None,
            })?;
        rec.upstream_ms = Some(start.elapsed().as_millis() as u64);
        rec.status = Some(resp.status().as_u16());

        let (mut rparts, rbody) = resp.into_parts();
        let policy = live.cfg.detect;
        let redacts =
            [policy.secrets, policy.pii, policy.entropy, policy.injection].contains(&Act::Redact);
        let encoded = rparts
            .headers
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
        // VEIL asked for a plain answer. One that comes compressed anyway
        // cannot be checked, so in enforce mode it is not passed on.
        if encoded && redacts && !monitor && fail_open {
            rec.action = Action::Unchecked;
            rec.note = Some("the answer came compressed, and went on unchecked".into());
        } else if encoded && redacts && !monitor {
            // The upstream did the work, so its estimate is spent.
            if let Some(r) = reservation {
                r.settle(
                    None,
                    rec.status.is_some_and(|s| (200..400).contains(&s)),
                    Instant::now(),
                );
            }
            return Err(Fail {
                status: StatusCode::BAD_GATEWAY,
                msg: "the answer came compressed, and VEIL reads only plain answers".into(),
                action: Some(Action::Refused),
                retry_after: None,
            });
        }
        let content_type = rparts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let watcher = Watcher::new(format, Some(&content_type), live.cfg.detect);
        strip_hop_by_hop(&mut rparts.headers);
        rparts.headers.append(header::VIA, VIA);
        let audit = self.audit.clone();
        let mut rec = rec.clone();
        let status = rec.status.unwrap_or(0);
        let done = move |summary: Summary| {
            if let Some(r) = reservation {
                let u = &summary.usage;
                let used = u.input + u.output + u.cache_read + u.cache_write;
                // No usage reported: the estimate is spent, so an answer VEIL
                // cannot read is not free.
                r.settle(
                    (used > 0).then_some(used),
                    (200..400).contains(&status),
                    Instant::now(),
                );
            }
            rec.answer = Some(summary);
            rec.duration_ms = start.elapsed().as_millis() as u64;
            audit.log(rec);
        };

        match format {
            // Enforce mode, a known API: the answer is rewritten so a secret
            // the model writes never reaches the agent.
            Some(format)
                if !monitor
                    && !encoded
                    && redacts
                    && content_type.starts_with("text/event-stream") =>
            {
                rparts.headers.remove(header::CONTENT_LENGTH);
                let body = Rewritten::new(rbody, format, policy, watcher, done);
                Ok(Response::from_parts(rparts, body.boxed()))
            }
            Some(format) if !monitor && !encoded && redacts && content_type.contains("json") => {
                let mut watcher = watcher;
                let raw = match Limited::new(rbody, MAX_REPLY).collect().await {
                    Ok(b) => b.to_bytes(),
                    Err(e) => {
                        let msg = format!(
                            "the answer could not be read whole to check it (limit {} MiB): {e}",
                            MAX_REPLY >> 20
                        );
                        watcher.feed(b"");
                        done(watcher.end(false, Some(msg.clone())));
                        return Err(Fail {
                            status: StatusCode::BAD_GATEWAY,
                            msg,
                            action: Some(Action::Refused),
                            retry_after: None,
                        });
                    }
                };
                watcher.feed(&raw);
                let mut summary = watcher.end(true, None);
                let body = match rewrite::redact_reply(format, &raw, &policy) {
                    Some((clean, hits)) if !hits.is_empty() => {
                        summary.redacted = hits.len();
                        Bytes::from(clean)
                    }
                    _ => raw,
                };
                done(summary);
                rparts
                    .headers
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
                Ok(Response::from_parts(
                    rparts,
                    Full::new(body).map_err(|never| match never {}).boxed(),
                ))
            }
            // Otherwise the answer goes through frame by frame, unchanged.
            // A copy is decoded on the side, and the record is written when
            // it ends.
            _ => {
                let body = Watched::new(rbody, watcher, done);
                Ok(Response::from_parts(rparts, body.boxed()))
            }
        }
    }
}

/// The header an agent brings its token in, over HTTP.
const AGENT_TOKEN: &str = "veil-agent-token";

/// The longest token believed: a real one is a few hundred bytes.
const MAX_AGENT_TOKEN: usize = 4096;

/// take_agent_token removes the agent's token from the headers, so it is never
/// forwarded to the MCP server, and returns it. A token that cannot be read is
/// returned as a string the control plane will refuse: a bad token is not no
/// token. A header sent more than once is one that cannot be read.
fn take_agent_token(headers: &mut hyper::HeaderMap) -> Option<String> {
    let several = headers.get_all(AGENT_TOKEN).iter().count() > 1;
    let first = headers.remove(AGENT_TOKEN)?;
    Some(match first.to_str() {
        Ok(t) if !several && !t.is_empty() && t.len() <= MAX_AGENT_TOKEN => t.to_string(),
        _ => "unreadable".to_string(),
    })
}

impl Proxy {
    /// handle_mcp passes one exchange with an MCP server over HTTP, every
    /// message through the route's guard. VEIL answers in JSON-RPC, which an
    /// MCP client reads, rather than in the model APIs' error shape.
    async fn handle_mcp(
        &self,
        req: Request<Incoming>,
        route: &Route,
        path: &str,
        guard: Arc<Guard>,
    ) -> Response<Body> {
        let monitor = guard.monitor();
        let (mut parts, body) = req.into_parts();
        let agent_token = take_agent_token(&mut parts.headers);
        let raw = match Limited::new(body, MAX_BODY).collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => {
                return rpc_fail(
                    &guard,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &Value::Null,
                    format!(
                        "cannot read the request (limit {} MiB): {e}",
                        MAX_BODY >> 20
                    ),
                );
            }
        };
        let mut call: Option<Call> = None;
        let send = if parts.method == hyper::Method::POST {
            if encoded(&parts.headers) && !monitor {
                return rpc_fail(
                    &guard,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    &Value::Null,
                    "the request is compressed, and VEIL reads only plain bodies".into(),
                );
            }
            let (g, r, tok) = (guard.clone(), raw.clone(), agent_token);
            let Ok((out, c)) =
                tokio::task::spawn_blocking(move || g.from_agent_as(&r, tok.as_deref())).await
            else {
                return rpc_fail(
                    &guard,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &Value::Null,
                    FAILED.into(),
                );
            };
            call = c;
            let sent = match out {
                Out::Send(b) => Bytes::from(b),
                Out::Reply(b) => {
                    // A blocked tool call is a tool error, which is a result;
                    // a message VEIL could not read is the client's error.
                    let unread =
                        serde_json::from_slice::<Value>(&b).is_ok_and(|v| v.get("error").is_some());
                    let status = if unread {
                        StatusCode::BAD_REQUEST
                    } else {
                        StatusCode::OK
                    };
                    return json_response(status, Bytes::from(b));
                }
                Out::Drop => {
                    return rpc_fail(
                        &guard,
                        StatusCode::BAD_REQUEST,
                        &Value::Null,
                        "the request was not passed on".into(),
                    );
                }
            };
            let msg: Value = serde_json::from_slice(&sent).unwrap_or(Value::Null);
            if let Err(e) = mcp_http::check_headers(&guard, &mut parts.headers, &msg)
                && !monitor
            {
                let id = call.as_ref().map_or(Value::Null, |c| c.id.clone());
                return rpc_fail(&guard, StatusCode::BAD_REQUEST, &id, e);
            }
            sent
        } else {
            raw
        };
        let id = call.as_ref().map_or(Value::Null, |c| c.id.clone());

        parts.uri = match target(route, path, parts.uri.query()) {
            Ok(u) => u,
            Err(f) => return rpc_fail(&guard, f.status, &id, f.msg),
        };
        strip_hop_by_hop(&mut parts.headers);
        parts.headers.remove(AGENT_TOKEN);
        parts.headers.remove(header::HOST);
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.remove(header::ACCEPT_ENCODING);
        parts.headers.append(header::VIA, VIA);
        let resp = match self
            .client
            .request(Request::from_parts(parts, Full::new(send)))
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return rpc_fail(
                    &guard,
                    StatusCode::BAD_GATEWAY,
                    &id,
                    format!("the MCP server did not answer: {e}"),
                );
            }
        };
        let (mut rparts, rbody) = resp.into_parts();
        strip_hop_by_hop(&mut rparts.headers);
        rparts.headers.append(header::VIA, VIA);
        if encoded(&rparts.headers) && !monitor {
            return rpc_fail(
                &guard,
                StatusCode::BAD_GATEWAY,
                &id,
                "the answer came compressed, and VEIL reads only plain answers".into(),
            );
        }
        // A redirect, whatever it says it is, would send the agent's client to
        // the server direct, past VEIL.
        if rparts.status.is_redirection() && !monitor {
            return rpc_fail(
                &guard,
                StatusCode::BAD_GATEWAY,
                &id,
                format!(
                    "the MCP server answered with a redirect ({}), which VEIL does not pass on",
                    rparts.status
                ),
            );
        }
        let content_type = rparts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();

        if content_type.starts_with("text/event-stream") {
            rparts.headers.remove(header::CONTENT_LENGTH);
            let body = EventBody::new(rbody, Events::new(guard, call));
            return Response::from_parts(rparts, body.boxed());
        }
        if content_type.contains("json") {
            let raw = match Limited::new(rbody, MAX_REPLY).collect().await {
                Ok(b) => b.to_bytes(),
                Err(e) => {
                    return rpc_fail(
                        &guard,
                        StatusCode::BAD_GATEWAY,
                        &id,
                        format!(
                            "the answer could not be read whole to check it (limit {} MiB): {e}",
                            MAX_REPLY >> 20
                        ),
                    );
                }
            };
            let answering = call.filter(|c| mcp_http::answers(&raw, c));
            let (g, r) = (guard.clone(), raw.clone());
            let out =
                match tokio::task::spawn_blocking(move || g.from_server(&r, answering.as_ref()))
                    .await
                {
                    Ok(out) => out,
                    Err(_) => {
                        return rpc_fail(
                            &guard,
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &id,
                            FAILED.into(),
                        );
                    }
                };
            let body = match out {
                Out::Send(b) | Out::Reply(b) => Bytes::from(b),
                Out::Drop => {
                    return rpc_fail(
                        &guard,
                        StatusCode::BAD_GATEWAY,
                        &id,
                        "the MCP server's answer was not passed on".into(),
                    );
                }
            };
            rparts
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
            return Response::from_parts(
                rparts,
                Full::new(body).map_err(|never| match never {}).boxed(),
            );
        }
        if monitor {
            return Response::from_parts(rparts, rbody.boxed());
        }
        // Not JSON-RPC: an accepted notification (no body), an error page, a
        // redirect. Whatever its status, the body is read: what has none goes
        // on empty, an answer that should have been JSON-RPC is refused, and
        // the rest goes on checked, with its status and headers, which an
        // agent needs (WWW-Authenticate starts its sign-in).
        let raw = match Limited::new(rbody, MAX_REPLY).collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => {
                return rpc_fail(
                    &guard,
                    StatusCode::BAD_GATEWAY,
                    &id,
                    format!("the answer could not be read whole to check it: {e}"),
                );
            }
        };
        if rparts.status.is_success() && !raw.is_empty() {
            return rpc_fail(
                &guard,
                StatusCode::BAD_GATEWAY,
                &id,
                format!("the MCP server answered with {content_type:?}, which VEIL does not read"),
            );
        }
        let body = if raw.is_empty()
            || matches!(
                rparts.status,
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            ) {
            Bytes::new()
        } else {
            Bytes::from(mcp_http::scrub_text(&guard, &raw))
        };
        if body.is_empty() {
            rparts.headers.remove(header::CONTENT_LENGTH);
        } else {
            rparts
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(body.len()));
        }
        Response::from_parts(
            rparts,
            Full::new(body).map_err(|never| match never {}).boxed(),
        )
    }
}

fn encoded(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
}

fn json_response(status: StatusCode, body: Bytes) -> Response<Body> {
    let mut resp = Response::new(Full::new(body).map_err(|never| match never {}).boxed());
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

/// rpc_fail answers an MCP client itself, logs why, and says so on stderr.
fn rpc_fail(guard: &Guard, status: StatusCode, id: &Value, msg: String) -> Response<Body> {
    eprintln!("veil mcp: {status}: {}", crate::visible::escape(&msg));
    guard.failed("to_agent", "", msg.clone());
    let body = serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32603, "message": format!("veil: {msg}")}});
    json_response(status, Bytes::from(body.to_string()))
}

/// target puts the request's path under the upstream's own path, so an
/// upstream like https://api.openai.com/v1 keeps its /v1.
fn target(route: &Route, path: &str, query: Option<&str>) -> Result<Uri, Fail> {
    let up = &route.upstream;
    let base = up.path().trim_end_matches('/');
    let q = query.map(|q| format!("?{q}")).unwrap_or_default();
    format!(
        "{}://{}{base}{path}{q}",
        up.scheme_str().unwrap_or("https"),
        up.authority().map_or("", |a| a.as_str())
    )
    .parse()
    .map_err(|e| refuse(StatusCode::BAD_REQUEST, format!("bad request path: {e}")))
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

/// serve accepts connections until shutdown resolves, then gives in-flight
/// answers up to DRAIN to finish.
pub async fn serve(listener: TcpListener, proxy: Arc<Proxy>, shutdown: impl Future<Output = ()>) {
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(e) => {
                        // Out of file descriptors, say: wait and keep serving.
                        eprintln!("veil: accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let proxy = proxy.clone();
                let svc = service_fn(move |req| {
                    let proxy = proxy.clone();
                    async move { Ok::<_, Infallible>(proxy.handle(req).await) }
                });
                // A client that sends its headers a byte a minute is dropped.
                let conn = hyper::server::conn::http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(10))
                    .serve_connection(TokioIo::new(stream), svc);
                let conn = graceful.watch(conn);
                tokio::spawn(async move {
                    if let Err(e) = conn.await {
                        eprintln!("veil: connection: {e}");
                    }
                });
            }
            () = &mut shutdown => break,
        }
    }
    drop(listener);
    tokio::select! {
        () = graceful.shutdown() => {}
        () = tokio::time::sleep(DRAIN) => eprintln!("veil: answers were still streaming {}s after shutdown began; closing them", DRAIN.as_secs()),
    }
}
