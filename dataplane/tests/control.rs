//! The data plane against a fake control plane: policies followed, applied
//! or refused, reported, and audit lines shipped.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use veil::config::{Config, Control};
use veil::control::{self, ControlClient};

#[derive(Default)]
struct Seen {
    statuses: Vec<Value>,
    audit: Vec<String>,
    tokens: Vec<String>,
}

/// fake serves policies in order, one per request past the version asked
/// after, and records what comes back.
async fn fake(policies: Vec<&'static str>) -> (String, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Seen::default()));
    let s = seen.clone();
    let policies = Arc::new(policies);
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (seen, policies) = (s.clone(), policies.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let (seen, policies) = (seen.clone(), policies.clone());
                    async move {
                        let token = req
                            .headers()
                            .get("authorization")
                            .map(|v| v.to_str().unwrap().to_string())
                            .unwrap_or_default();
                        seen.lock().unwrap().tokens.push(token);
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or("").to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let (status, out) = match path.as_str() {
                            "/v1/plane/policy" => {
                                let after: usize = query
                                    .split('&')
                                    .find_map(|kv| kv.strip_prefix("after="))
                                    .and_then(|v| v.parse().ok())
                                    .unwrap_or(0);
                                match policies.get(after) {
                                    Some(p) => (StatusCode::OK, json!({"version": after + 1, "hash": format!("h{}", after + 1), "body": p}).to_string()),
                                    None => {
                                        tokio::time::sleep(Duration::from_millis(200)).await;
                                        (StatusCode::NOT_MODIFIED, String::new())
                                    }
                                }
                            }
                            "/v1/plane/status" => {
                                seen.lock()
                                    .unwrap()
                                    .statuses
                                    .push(serde_json::from_slice(&body).unwrap());
                                (StatusCode::NO_CONTENT, String::new())
                            }
                            "/v1/plane/audit" => {
                                let text = String::from_utf8(body.to_vec()).unwrap();
                                seen.lock()
                                    .unwrap()
                                    .audit
                                    .extend(text.lines().map(str::to_string));
                                (StatusCode::ACCEPTED, "{}".into())
                            }
                            _ => (StatusCode::NOT_FOUND, String::new()),
                        };
                        let mut resp = Response::new(Full::new(Bytes::from(out)));
                        *resp.status_mut() = status;
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (url, seen)
}

fn client(url: &str, env: &str) -> Arc<ControlClient> {
    // SAFETY: each test sets its own variable, before any thread reads it.
    unsafe { std::env::set_var(env, "plane-token-0123456789") };
    let c = Control {
        url: url.parse().unwrap(),
        name: Some("laptop".into()),
        token_env: env.into(),
        audit: true,
        require: false,
    };
    Arc::new(ControlClient::new(&c).unwrap())
}

async fn until(what: &str, mut ok: impl FnMut() -> bool) {
    for _ in 0..100 {
        if ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{what} never happened");
}

#[tokio::test]
async fn policies_are_followed_applied_or_refused_and_reported() {
    let (url, seen) = fake(vec![
        "allow_models = [\"claude-haiku-*\"]\n",
        "listen = \"0.0.0.0:1\"\n",
        "mode = \"monitor\"\n[[mcp.rules]]\nname = \"no deletes\"\nwhen = 'tool.startsWith(\"delete\")'\naction = \"deny\"\n",
    ])
    .await;
    let applied = Arc::new(Mutex::new(Vec::<Config>::new()));
    let a = applied.clone();
    let (first_tx, first_rx) = oneshot::channel();
    let local = "mode = \"enforce\"\n";
    let follow = tokio::spawn(control::follow(
        client(&url, "VEIL_TEST_TOKEN_FOLLOW"),
        control::Base::shared(local.into(), false),
        move |c| a.lock().unwrap().push(c),
        Some(first_tx),
    ));
    tokio::time::timeout(Duration::from_secs(5), first_rx)
        .await
        .unwrap()
        .unwrap();
    until("three reports", || seen.lock().unwrap().statuses.len() == 3).await;
    follow.abort();

    let st = seen.lock().unwrap();
    let report: Vec<(u64, bool)> = st
        .statuses
        .iter()
        .map(|s| (s["version"].as_u64().unwrap(), s["ok"].as_bool().unwrap()))
        .collect();
    assert_eq!(report, [(1, true), (2, false), (3, true)]);
    assert!(
        st.statuses[1]["error"]
            .as_str()
            .unwrap()
            .contains("this data plane's own")
    );
    assert!(
        st.tokens
            .iter()
            .all(|t| t == "Bearer plane-token-0123456789")
    );
    // The refused one never applied; the others did, over the local config.
    let applied = applied.lock().unwrap();
    assert_eq!(applied.len(), 2);
    assert_eq!(applied[0].allow_models, ["claude-haiku-*"]);
    assert_eq!(applied[0].mode, veil::config::Mode::Enforce);
    assert_eq!(applied[1].mode, veil::config::Mode::Monitor);
    assert!(
        applied[1]
            .mcp
            .rules
            .decide("fs", "delete_repo", &json!({}))
            .denied_by
            .is_some()
    );
}

#[tokio::test]
async fn monitor_on_the_command_line_wins_over_a_policy() {
    let (url, _seen) = fake(vec!["mode = \"enforce\"\n"]).await;
    let applied = Arc::new(Mutex::new(Vec::<Config>::new()));
    let a = applied.clone();
    let (first_tx, first_rx) = oneshot::channel();
    let follow = tokio::spawn(control::follow(
        client(&url, "VEIL_TEST_TOKEN_MONITOR"),
        control::Base::shared(String::new(), true),
        move |c| a.lock().unwrap().push(c),
        Some(first_tx),
    ));
    tokio::time::timeout(Duration::from_secs(5), first_rx)
        .await
        .unwrap()
        .unwrap();
    follow.abort();
    assert_eq!(applied.lock().unwrap()[0].mode, veil::config::Mode::Monitor);
}

#[tokio::test]
async fn audit_lines_are_shipped_and_the_last_ones_sent_at_the_end() {
    let (url, seen) = fake(vec![]).await;
    let (tx, rx) = mpsc::channel(100);
    let ship = tokio::spawn(control::ship(client(&url, "VEIL_TEST_TOKEN_SHIP"), rx));
    for i in 0..3 {
        tx.send(format!("{{\"action\":\"forwarded\",\"n\":{i}}}").into_bytes())
            .await
            .unwrap();
    }
    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), ship)
        .await
        .unwrap()
        .unwrap();
    let audit = &seen.lock().unwrap().audit;
    assert_eq!(audit.len(), 3, "{audit:?}");
    assert!(audit[2].contains("\"n\":2"));
}

#[test]
fn a_missing_token_is_an_error_at_start() {
    let c = Control {
        url: "http://127.0.0.1:1".parse().unwrap(),
        name: None,
        token_env: "VEIL_TEST_TOKEN_UNSET".into(),
        audit: true,
        require: false,
    };
    let err = ControlClient::new(&c).err().unwrap();
    assert!(err.contains("VEIL_TEST_TOKEN_UNSET"));
}

#[tokio::test]
async fn a_reload_keeps_the_policy_in_force_and_names_what_needs_a_restart() {
    let (url, _seen) = fake(vec!["allow_models = [\"claude-haiku-*\"]\n"]).await;
    let base = control::Base::shared("mode = \"monitor\"\n".into(), false);
    let applied = Arc::new(Mutex::new(Vec::<Config>::new()));
    let a = applied.clone();
    let (first_tx, first_rx) = oneshot::channel();
    let follow = tokio::spawn(control::follow(
        client(&url, "VEIL_TEST_TOKEN_RELOAD"),
        base.clone(),
        move |c| a.lock().unwrap().push(c),
        Some(first_tx),
    ));
    tokio::time::timeout(Duration::from_secs(5), first_rx)
        .await
        .unwrap()
        .unwrap();
    follow.abort();

    let a = applied.clone();
    let apply = move |c: Config| a.lock().unwrap().push(c);
    let restart = control::reload(
        &base,
        "mode = \"monitor\"\nlisten = \"127.0.0.1:9\"\n[limits]\nrequests_per_minute = 5\n".into(),
        &apply,
    )
    .unwrap();
    assert_eq!(restart, ["listen"]);
    {
        let applied = applied.lock().unwrap();
        let last = applied.last().unwrap();
        // The new file's limit, under the policy still in force.
        assert_eq!(last.limits.requests_per_minute, Some(5));
        assert_eq!(last.allow_models, ["claude-haiku-*"]);
    }
    // A file that does not parse changes nothing.
    let before = applied.lock().unwrap().len();
    assert!(control::reload(&base, "mode = \"loud\"\n".into(), &apply).is_err());
    assert_eq!(applied.lock().unwrap().len(), before);
    assert!(
        base.lock()
            .unwrap()
            .text
            .contains("requests_per_minute = 5")
    );
}
