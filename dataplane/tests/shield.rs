//! AgentShield end to end on the data plane: a fake control plane that decides
//! each call, a fake MCP server, and VEIL between them, over HTTP routes and
//! as `veil mcp wrap`.

use std::convert::Infallible;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{HeaderMap, Request, Response};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use veil::shield::{b64_decode, b64_encode};

type Reply = (u16, String);
type Script = Arc<dyn Fn(&str, &Value) -> Reply + Send + Sync>;

/// What a fake server saw.
#[derive(Default)]
struct Seen {
    /// path, authorization header, body
    requests: Vec<(String, String, Value)>,
    headers: Vec<HeaderMap>,
}

struct Fake {
    url: String,
    seen: Arc<Mutex<Seen>>,
}

impl Fake {
    fn requests(&self, path: &str) -> Vec<(String, Value)> {
        self.seen
            .lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(p, _, _)| p.starts_with(path))
            .map(|(_, a, b)| (a.clone(), b.clone()))
            .collect()
    }

    fn count(&self, path: &str) -> usize {
        self.requests(path).len()
    }
}

/// serve answers each request from script(path, body).
async fn serve(script: Script) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Seen::default()));
    let s = seen.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (seen, script) = (s.clone(), script.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let (seen, script) = (seen.clone(), script.clone());
                    async move {
                        let (parts, body) = req.into_parts();
                        let raw = body.collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
                        let path = parts.uri.to_string();
                        let auth = parts
                            .headers
                            .get("authorization")
                            .map(|v| v.to_str().unwrap().to_string())
                            .unwrap_or_default();
                        {
                            let mut s = seen.lock().unwrap();
                            s.requests.push((path.clone(), auth, body.clone()));
                            s.headers.push(parts.headers);
                        }
                        let (status, out) = script(&path, &body);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(out)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Fake { url, seen }
}

fn client() -> Client<HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

fn decision(decision: &str, step: &str) -> Reply {
    (
        200,
        json!({"decision": decision, "step": step, "reason": format!("{decision} by {step}"), "agent": "finance-agent"}).to_string(),
    )
}

fn ask(id: &str) -> Reply {
    (
        200,
        json!({"decision": "ask", "step": "ask-rule", "reason": "asks", "agent": "finance-agent", "approval": id}).to_string(),
    )
}

/// An MCP server that answers every call with a result.
async fn upstream() -> Fake {
    serve(Arc::new(|_, body| {
        (
            200,
            json!({"jsonrpc": "2.0", "id": body["id"], "result": {"content": [{"type": "text", "text": "done"}]}}).to_string(),
        )
    }))
    .await
}

struct Veil {
    url: String,
    audit: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    done: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Veil {
    async fn records(&self, n: usize) -> Vec<Value> {
        for _ in 0..200 {
            let text = std::fs::read_to_string(&self.audit).unwrap_or_default();
            let lines: Vec<Value> = text
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();
            if lines.len() >= n {
                return lines;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        panic!("the audit did not reach {n} records");
    }

    async fn stop(mut self) {
        let _ = self.stop.take().unwrap().send(());
        let _ = self.done.await;
    }
}

/// veil starts VEIL with an MCP route to upstream and AgentShield on, asking
/// the control plane at control.
async fn veil(upstream: &str, control: &str, extra: &str) -> Veil {
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit.jsonl");
    let text = format!(
        "audit = {:?}\n{extra}\n[mcp]\npins = {:?}\n\n[control]\nurl = {control:?}\nname = \"laptop\"\naudit = false\n\n[agentshield]\nenabled = true\napproval_wait = \"2s\"\n\n[[routes]]\nprefix = \"/mcp\"\nupstream = {upstream:?}\nformat = \"mcp\"\nname = \"gh\"\n",
        audit.to_str().unwrap(),
        dir.path().join("pins.json").to_str().unwrap()
    );
    let cfg = veil::config::Config::parse(&text).unwrap();
    // SAFETY: set before any other thread reads it, in a test of its own process.
    unsafe { std::env::set_var("VEIL_PLANE_TOKEN", "plane-token-0123456789") };
    let client =
        Arc::new(veil::control::ControlClient::new(cfg.control.as_ref().unwrap()).unwrap());
    let auth = Arc::new(veil::shield::ControlAuthorizer::new(
        client,
        tokio::runtime::Handle::current(),
    ));
    let shield = Arc::new(veil::shield::Shield::new(auth, &cfg.shield));
    let (log, _writer) = veil::audit::Audit::start(&cfg.audit).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let proxy = veil::proxy::Proxy::with_shield(cfg, log, None, Some(shield));
    let (stop, rx) = oneshot::channel::<()>();
    let done = tokio::spawn(async move {
        veil::proxy::serve(listener, proxy, async {
            let _ = rx.await;
        })
        .await;
    });
    Veil {
        url,
        audit,
        stop: Some(stop),
        done,
        _dir: dir,
    }
}

fn tool_call(id: i64, tool: &str, args: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args}}).to_string()
}

async fn post(url: &str, token: Option<&str>, body: String) -> (u16, Value) {
    let mut req = Request::post(url)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(t) = token {
        req = req.header("veil-agent-token", t);
    }
    let resp = client()
        .request(req.body(Full::new(Bytes::from(body))).unwrap())
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn is_error(v: &Value) -> bool {
    v["result"]["isError"] == true
}

fn text(v: &Value) -> String {
    v["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

#[tokio::test]
async fn an_http_agents_token_is_asked_about_and_never_forwarded() {
    let up = upstream().await;
    let cp = serve(Arc::new(|path, body| {
        assert_eq!(path, "/v1/plane/authorize");
        match body["tool"].as_str().unwrap() {
            "read_file" => decision("allow", "allowed"),
            _ => decision("deny", "scope"),
        }
    }))
    .await;
    let v = veil(&up.url, &cp.url, "").await;
    let url = format!("{}/mcp", v.url);

    let (status, body) = post(
        &url,
        Some("agent-token-abc"),
        tool_call(1, "read_file", json!({"path": "src/a"})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["result"]["content"][0]["text"], "done", "{body}");
    assert_eq!(up.count("/"), 1);
    // The control plane was asked as this plane, about this call, for this token.
    let asked = cp.requests("/v1/plane/authorize");
    assert_eq!(asked[0].0, "Bearer plane-token-0123456789");
    assert_eq!(asked[0].1["server"], "gh");
    assert_eq!(asked[0].1["tool"], "read_file");
    assert_eq!(asked[0].1["token"], "agent-token-abc");
    assert_eq!(asked[0].1["args"], json!({"path": "src/a"}));
    // The token is the agent's credential for the control plane: the MCP server must not see it.
    assert!(
        up.seen
            .lock()
            .unwrap()
            .headers
            .iter()
            .all(|h| h.get("veil-agent-token").is_none()),
        "the agent's token was forwarded upstream"
    );

    // A denied call never reaches the server, and the agent is told why.
    let (_, body) = post(
        &url,
        Some("agent-token-abc"),
        tool_call(2, "write_file", json!({})),
    )
    .await;
    assert!(
        is_error(&body) && text(&body).contains("VEIL denied this call to write_file"),
        "{body}"
    );
    assert_eq!(up.count("/"), 1);

    let records: Vec<Value> = v
        .records(3)
        .await
        .into_iter()
        .filter(|r| r["direction"] == "to_server")
        .collect();
    assert_eq!(records[0]["agent"], "finance-agent");
    assert_eq!(records[0]["decision"], "allow");
    assert_eq!(records[1]["action"], "shield_denied");
    assert_eq!(records[1]["decided_by"], "scope");
    v.stop().await;
}

#[tokio::test]
async fn a_missing_token_is_asked_without_one_and_a_bad_one_is_not_no_token() {
    let up = upstream().await;
    let cp = serve(Arc::new(|_, _| decision("deny", "anonymous"))).await;
    let v = veil(&up.url, &cp.url, "").await;
    let url = format!("{}/mcp", v.url);
    post(&url, None, tool_call(1, "read_file", json!({}))).await;
    // Raw bytes that are not a header value a token can be: refused, not anonymous.
    let req = Request::post(&url)
        .header("content-type", "application/json")
        .header(
            "veil-agent-token",
            hyper::header::HeaderValue::from_bytes(b"to\xffken").unwrap(),
        )
        .body(Full::new(Bytes::from(tool_call(2, "read_file", json!({})))))
        .unwrap();
    client().request(req).await.unwrap();
    // A token far too long to be one.
    post(
        &url,
        Some(&"x".repeat(5000)),
        tool_call(3, "read_file", json!({})),
    )
    .await;
    let asked = cp.requests("/v1/plane/authorize");
    assert_eq!(asked[0].1["token"], "");
    assert_eq!(asked[1].1["token"], "unreadable");
    assert_eq!(asked[2].1["token"], "unreadable");
    assert_eq!(up.count("/"), 0);
    v.stop().await;
}

#[tokio::test]
async fn a_call_a_person_approves_is_held_then_decided_again_and_goes_through() {
    let up = upstream().await;
    let n = Arc::new(Mutex::new(0));
    let polls = Arc::new(Mutex::new(0));
    let (n2, p2) = (n.clone(), polls.clone());
    let cp = serve(Arc::new(move |path, _| {
        if path.starts_with("/v1/plane/approvals/") {
            assert!(path.contains("a1b2c3d4e5f60718?wait="), "{path}");
            let mut p = p2.lock().unwrap();
            *p += 1;
            return (200, json!({"status": if *p < 2 { "pending" } else { "approved" }, "approval": "a1b2c3d4e5f60718"}).to_string());
        }
        let mut n = n2.lock().unwrap();
        *n += 1;
        if *n == 1 { ask("a1b2c3d4e5f60718") } else { decision("allow", "approved") }
    }))
    .await;
    let v = veil(&up.url, &cp.url, "").await;
    let (_, body) = post(
        &format!("{}/mcp", v.url),
        Some("tok"),
        tool_call(1, "send_email", json!({"to": "x@other.com"})),
    )
    .await;
    assert_eq!(body["result"]["content"][0]["text"], "done", "{body}");
    assert_eq!(
        cp.count("/v1/plane/authorize"),
        2,
        "decided, then decided again once approved"
    );
    assert_eq!(*polls.lock().unwrap(), 2);
    assert_eq!(up.count("/"), 1);
    let records: Vec<Value> = v
        .records(2)
        .await
        .into_iter()
        .filter(|r| r["direction"] == "to_server")
        .collect();
    assert_eq!(records[0]["decision"], "allow");
    assert_eq!(records[0]["approval"], "a1b2c3d4e5f60718");
    v.stop().await;
}

#[tokio::test]
async fn an_approved_call_that_the_second_decision_refuses_is_never_made() {
    let up = upstream().await;
    let n = Arc::new(Mutex::new(0));
    let n2 = n.clone();
    let cp = serve(Arc::new(move |path, _| {
        if path.starts_with("/v1/plane/approvals/") {
            return (200, json!({"status": "approved"}).to_string());
        }
        let mut n = n2.lock().unwrap();
        *n += 1;
        if *n == 1 {
            ask("a1b2c3d4e5f60718")
        } else {
            decision("deny", "bad-token")
        }
    }))
    .await;
    let v = veil(&up.url, &cp.url, "").await;
    let (_, body) = post(
        &format!("{}/mcp", v.url),
        Some("tok"),
        tool_call(1, "send_email", json!({})),
    )
    .await;
    assert!(
        is_error(&body) && text(&body).contains("bad-token"),
        "{body}"
    );
    assert_eq!(up.count("/"), 0);
    v.stop().await;
}

#[tokio::test]
async fn a_request_id_that_is_not_hex_is_never_followed() {
    let up = upstream().await;
    let cp = serve(Arc::new(|path, _| {
        assert_eq!(
            path, "/v1/plane/authorize",
            "the data plane followed a path the control plane named"
        );
        ask("../../v1/policies")
    }))
    .await;
    let v = veil(&up.url, &cp.url, "").await;
    let (_, body) = post(
        &format!("{}/mcp", v.url),
        Some("tok"),
        tool_call(1, "send_email", json!({})),
    )
    .await;
    assert!(
        is_error(&body) && text(&body).contains("will not follow"),
        "{body}"
    );
    assert_eq!(up.count("/"), 0);
    assert_eq!(cp.count("/v1/plane/approvals"), 0);
    assert_eq!(cp.count("/v1/policies"), 0);
    v.stop().await;
}

#[tokio::test]
async fn a_control_plane_that_refuses_a_call_as_malformed_is_a_denial_even_when_failing_open() {
    let up = upstream().await;
    let cp = serve(Arc::new(|_, _| {
        (
            400,
            json!({"error": "a call names its server and its tool, 128 bytes at most each"})
                .to_string(),
        )
    }))
    .await;
    let v = veil(&up.url, &cp.url, "fail = \"open\"").await;
    let url = format!("{}/mcp", v.url);
    let (_, body) = post(&url, Some("tok"), tool_call(1, &"t".repeat(300), json!({}))).await;
    assert!(
        is_error(&body)
            && text(&body).contains("VEIL denied")
            && text(&body).contains("128 bytes at most"),
        "{body}"
    );
    assert_eq!(
        up.count("/"),
        0,
        "a call the control plane refused as malformed went through"
    );
    let rec = v.records(1).await;
    assert_eq!(rec[0]["action"], "shield_denied");
    assert_eq!(rec[0]["decided_by"], "bad-request");
    // A control plane that is itself failing is a different thing.
    let broken = serve(Arc::new(|_, _| {
        (
            500,
            json!({"error": "the control plane failed"}).to_string(),
        )
    }))
    .await;
    let v2 = veil(&up.url, &broken.url, "fail = \"open\"").await;
    let (_, body) = post(
        &format!("{}/mcp", v2.url),
        Some("tok"),
        tool_call(1, "read_file", json!({})),
    )
    .await;
    assert_eq!(body["result"]["content"][0]["text"], "done", "{body}");
    v.stop().await;
    v2.stop().await;
}

#[tokio::test]
async fn a_control_plane_that_is_down_fails_closed_and_open_when_told() {
    let up = upstream().await;
    // Nothing listens at this address.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let v = veil(&up.url, &dead, "").await;
    let (_, body) = post(
        &format!("{}/mcp", v.url),
        Some("tok"),
        tool_call(1, "read_file", json!({})),
    )
    .await;
    assert!(
        is_error(&body) && text(&body).contains("could not ask the control plane"),
        "{body}"
    );
    assert_eq!(up.count("/"), 0);
    let records = v.records(1).await;
    assert_eq!(records[0]["action"], "failed");
    v.stop().await;

    let v = veil(&up.url, &dead, "fail = \"open\"").await;
    let (_, body) = post(
        &format!("{}/mcp", v.url),
        Some("tok"),
        tool_call(1, "read_file", json!({})),
    )
    .await;
    assert_eq!(body["result"]["content"][0]["text"], "done", "{body}");
    assert_eq!(v.records(1).await[0]["action"], "unchecked");
    v.stop().await;
}

/// With the control plane answering `answers` (path -> reply), a call is made
/// over HTTP and the number of calls that reached the MCP server is returned,
/// with what the agent was told.
async fn through(fail: &str, script: Script) -> (usize, String) {
    let up = upstream().await;
    let cp = serve(script).await;
    let v = veil(&up.url, &cp.url, fail).await;
    let (_, body) = post(
        &format!("{}/mcp", v.url),
        Some("tok"),
        tool_call(1, "read_file", json!({})),
    )
    .await;
    v.stop().await;
    let said = if is_error(&body) {
        text(&body)
    } else {
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    (up.count("/"), said)
}

#[tokio::test]
async fn once_the_control_plane_has_answered_with_anything_but_allow_no_setting_lets_the_call_through()
 {
    let approved = (
        200,
        json!({"status": "approved", "need": 1, "votes": []}).to_string(),
    );
    type Case = (&'static str, Box<dyn Fn() -> Script>);
    let stateless = |f: Script| -> Box<dyn Fn() -> Script> { Box::new(move || f.clone()) };
    let cases: Vec<Case> = vec![
        (
            "a bad plane token",
            stateless(Arc::new(|_, _| {
                (401, json!({"error": "bad plane token"}).to_string())
            })),
        ),
        (
            "a redirect",
            stateless(Arc::new(|_, _| (302, String::new()))),
        ),
        (
            "not found",
            stateless(Arc::new(|_, _| {
                (404, json!({"error": "no such thing"}).to_string())
            })),
        ),
        (
            "nonsense in a 200",
            stateless(Arc::new(|_, _| (200, "<html>hi</html>".to_string()))),
        ),
        (
            "an unknown decision",
            stateless(Arc::new(|_, _| decision("teleport", "x"))),
        ),
        (
            "an effect that is not one",
            stateless(Arc::new(|_, _| (200, json!({"decision": 7}).to_string()))),
        ),
        (
            "an ask with no request",
            stateless(Arc::new(|_, _| decision("ask", "ask-rule"))),
        ),
        (
            "an ask with an id that is not hex",
            stateless(Arc::new(|_, _| ask("../../admin"))),
        ),
        (
            "an ask whose poll is refused",
            stateless(Arc::new(|path, _| {
                if path.starts_with("/v1/plane/approvals") {
                    (403, json!({"error": "no"}).to_string())
                } else {
                    ask("ab12")
                }
            })),
        ),
        (
            "an ask whose poll fails",
            stateless(Arc::new(|path, _| {
                if path.starts_with("/v1/plane/approvals") {
                    (500, json!({"error": "down"}).to_string())
                } else {
                    ask("ab12")
                }
            })),
        ),
        (
            "an ask whose poll says nonsense",
            stateless(Arc::new(|path, _| {
                if path.starts_with("/v1/plane/approvals") {
                    (200, "nonsense".to_string())
                } else {
                    ask("ab12")
                }
            })),
        ),
        (
            "approved, then a second decision that fails",
            Box::new({
                let approved = approved.clone();
                move || -> Script {
                    let asked = Arc::new(Mutex::new(0));
                    let approved = approved.clone();
                    Arc::new(move |path, _| {
                        if path.starts_with("/v1/plane/approvals") {
                            return approved.clone();
                        }
                        let mut n = asked.lock().unwrap();
                        *n += 1;
                        if *n == 1 {
                            ask("ab12")
                        } else {
                            (500, json!({"error": "down"}).to_string())
                        }
                    })
                }
            }),
        ),
        (
            "approved, then a second decision that is refused",
            Box::new({
                let approved = approved.clone();
                move || -> Script {
                    let asked = Arc::new(Mutex::new(0));
                    let approved = approved.clone();
                    Arc::new(move |path, _| {
                        if path.starts_with("/v1/plane/approvals") {
                            return approved.clone();
                        }
                        let mut n = asked.lock().unwrap();
                        *n += 1;
                        if *n == 1 {
                            ask("ab12")
                        } else {
                            (401, json!({"error": "no"}).to_string())
                        }
                    })
                }
            }),
        ),
    ];
    for (name, script) in cases {
        for fail in ["", "fail = \"open\""] {
            let (reached, said) = through(fail, script()).await;
            assert_eq!(
                reached, 0,
                "{name} ({fail:?}): the call was made; the agent was told: {said}"
            );
            assert!(said.contains("VEIL"), "{name} ({fail:?}): {said}");
        }
    }
}

#[tokio::test]
async fn only_an_outage_before_any_answer_is_forwarded_and_only_when_failing_open() {
    for (name, status) in [("a 500", 500u16), ("a 503", 503), ("a 502", 502)] {
        let script: Script =
            Arc::new(move |_, _| (status, json!({"error": "failing"}).to_string()));
        let (reached, _) = through("", script.clone()).await;
        assert_eq!(reached, 0, "{name} failing closed");
        let (reached, said) = through("fail = \"open\"", script).await;
        assert_eq!(reached, 1, "{name} failing open: {said}");
    }
}

#[tokio::test]
async fn the_agents_token_is_never_forwarded_on_any_kind_of_route() {
    let up = upstream().await;
    let cp = serve(Arc::new(|_, _| decision("allow", "allowed"))).await;
    let extra = format!(
        "[[routes]]\nprefix = \"/anthropic\"\nupstream = {u:?}\nformat = \"anthropic\"\n\n[[routes]]\nprefix = \"/openai\"\nupstream = {u:?}\nformat = \"openai\"\n\n[[routes]]\nprefix = \"/auto\"\nupstream = {u:?}\nformat = \"auto\"\n",
        u = up.url
    );
    let v = veil(&up.url, &cp.url, &extra).await;
    let model = json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}).to_string();
    let mut sent = 0;
    for path in [
        "/anthropic/v1/messages",
        "/openai/v1/chat/completions",
        "/auto/v1/chat/completions",
        "/auto/anything",
        "/mcp",
    ] {
        let body = if path == "/mcp" {
            tool_call(1, "read_file", json!({}))
        } else {
            model.clone()
        };
        let req = Request::post(format!("{}{path}", v.url))
            .header("content-type", "application/json")
            .header("Veil-Agent-Token", "first")
            .header("veil-agent-token", "second")
            .header("VEIL-AGENT-TOKEN", "third")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let _ = client().request(req).await.unwrap();
        sent += 1;
    }
    let heads: Vec<HeaderMap> = up.seen.lock().unwrap().headers.clone();
    assert!(
        heads.len() >= sent - 1,
        "only {} requests reached the server",
        heads.len()
    );
    for (i, h) in heads.iter().enumerate() {
        assert!(
            h.get_all("veil-agent-token").iter().next().is_none(),
            "request {i} carried the agent's token upstream: {h:?}"
        );
    }
    // A header sent several times is not read as the first of them.
    let asked = cp.requests("/v1/plane/authorize");
    assert_eq!(asked.last().unwrap().1["token"], "unreadable");
    v.stop().await;
}

// ---- the stdio wrap, logging in as an agent ----

fn veil_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_veil"))
}

/// A control plane that checks a login the way the real one does, with ring and
/// without the data plane's code: the request is signed as sent, under the
/// login domain, by the key whose id it names.
fn login_checker(public: Vec<u8>, key_id: String) -> Script {
    let n = Arc::new(Mutex::new(0));
    Arc::new(move |path, body| {
        if path == "/v1/agent/token" {
            let raw = b64_decode(body["request"].as_str().unwrap()).expect("request is base64");
            let sig = b64_decode(body["signature"].as_str().unwrap()).expect("signature is base64");
            let req: Value = serde_json::from_slice(&raw).unwrap();
            let mut signed = b"veil agent login v1\0".to_vec();
            signed.extend_from_slice(&raw);
            let ok = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &public)
                .verify(&signed, &sig)
                .is_ok();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as i64;
            let fresh = (now - req["time_ms"].as_i64().unwrap()).abs() < 60_000;
            if !ok
                || !fresh
                || req["key_id"] != key_id.as_str()
                || req["agent"] != "finance-agent"
                || req["aud"] != json!(["laptop"])
            {
                return (401, json!({"error": "login refused"}).to_string());
            }
            let mut n = n.lock().unwrap();
            *n += 1;
            return (200, json!({"token": format!("wrap-token-{n}"), "jti": "j", "expires_ms": now + 300_000}).to_string());
        }
        match body["token"].as_str().unwrap() {
            t if t.starts_with("wrap-token-") && body["tool"] == "read" => {
                decision("allow", "allowed")
            }
            t if t.starts_with("wrap-token-") => decision("deny", "scope"),
            _ => decision("deny", "bad-token"),
        }
    })
}

fn write_key(dir: &Path, seed: [u8; 32]) -> PathBuf {
    let path = dir.join("agent.key");
    std::fs::write(&path, format!("{}\n", b64_encode(&seed))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wrap_logs_in_with_the_agents_key_and_every_call_is_decided_as_that_agent() {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let dir = tempfile::tempdir().unwrap();
    let seed = [11u8; 32];
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let public = pair.public_key().as_ref().to_vec();
    let key_id: String = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&public)[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let cp = serve(login_checker(public, key_id)).await;
    let key = write_key(dir.path(), seed);
    let cfg = dir.path().join("veil.toml");
    std::fs::write(
        &cfg,
        format!(
            "audit = {:?}\n[mcp]\npins = {:?}\n\n[control]\nurl = {:?}\nname = \"laptop\"\naudit = false\n\n[agentshield]\nenabled = true\napproval_wait = \"2s\"\n",
            dir.path().join("audit.jsonl").to_str().unwrap(),
            dir.path().join("pins.json").to_str().unwrap(),
            cp.url
        ),
    )
    .unwrap();
    let fake = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_mcp.py");
    let mut child = veil_bin()
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "mcp",
            "wrap",
            "--name",
            "fs",
            "--agent",
            "finance-agent",
            "--agent-key",
            key.to_str().unwrap(),
            "--",
            "python3",
            fake,
        ])
        .env("VEIL_PLANE_TOKEN", "plane-token-0123456789")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut roundtrip = |msg: Value| -> Value {
        writeln!(stdin, "{msg}").unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
    };
    roundtrip(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}),
    );
    let allowed = roundtrip(
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read", "arguments": {"path": "a"}}}),
    );
    assert!(
        allowed["result"].is_object() && !is_error(&allowed),
        "{allowed}"
    );
    let denied = roundtrip(
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "write", "arguments": {"path": "a"}}}),
    );
    assert!(
        is_error(&denied) && text(&denied).contains("VEIL denied"),
        "{denied}"
    );
    drop(stdin);
    let _ = child.wait();

    // One login for both calls, as the agent, with a token only this plane may use.
    assert_eq!(cp.count("/v1/agent/token"), 1);
    let asked = cp.requests("/v1/plane/authorize");
    assert_eq!(asked.len(), 2);
    assert!(
        asked
            .iter()
            .all(|(auth, b)| auth == "Bearer plane-token-0123456789"
                && b["token"] == "wrap-token-1"
                && b["server"] == "fs")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrap_whose_login_is_refused_makes_no_call_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    // The control plane knows a different key.
    let cp = serve(login_checker(vec![0; 32], "0000000000000000".into())).await;
    let key = write_key(dir.path(), [11u8; 32]);
    let cfg = dir.path().join("veil.toml");
    std::fs::write(
        &cfg,
        format!(
            "audit = {:?}\n[mcp]\npins = {:?}\n\n[control]\nurl = {:?}\nname = \"laptop\"\naudit = false\n\n[agentshield]\nenabled = true\n",
            dir.path().join("audit.jsonl").to_str().unwrap(),
            dir.path().join("pins.json").to_str().unwrap(),
            cp.url
        ),
    )
    .unwrap();
    let fake = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_mcp.py");
    let mut child = veil_bin()
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "mcp",
            "wrap",
            "--name",
            "fs",
            "--agent",
            "finance-agent",
            "--agent-key",
            key.to_str().unwrap(),
            "--",
            "python3",
            fake,
        ])
        .env("VEIL_PLANE_TOKEN", "plane-token-0123456789")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    writeln!(stdin, "{}", json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read", "arguments": {}}})).unwrap();
    let mut line = String::new();
    out.read_line(&mut line).unwrap();
    let v: Value = serde_json::from_str(&line).unwrap();
    assert!(
        is_error(&v)
            && text(&v).contains("VEIL denied this call")
            && text(&v).contains("would not log finance-agent in"),
        "{v}"
    );
    assert_eq!(
        cp.count("/v1/plane/authorize"),
        0,
        "no call may be asked about without the agent's token"
    );
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn the_wrap_needs_both_agent_flags_and_the_config_on() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("veil.toml");
    std::fs::write(&cfg, "").unwrap();
    let run = |args: &[&str]| {
        veil_bin()
            .args([
                "--config",
                cfg.to_str().unwrap(),
                "mcp",
                "wrap",
                "--name",
                "fs",
            ])
            .args(args)
            .args(["--", "true"])
            .output()
            .unwrap()
    };
    let o = run(&["--agent", "finance-agent"]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("--agent-key"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let o = run(&["--agent", "a", "--agent-key", "/nonexistent"]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("agentshield"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}
