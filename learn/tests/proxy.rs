//! The proxy end to end: a fake model API on one port, VEIL on another, and
//! a client talking to VEIL.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::channel::Channel;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{HeaderMap, Request, Response};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Default)]
struct Seen {
    path: String,
    headers: HeaderMap,
    body: String,
}

/// fake_api records the request it gets. On /stream it sends one event,
/// waits for release, then sends the second: the test can see whether the
/// first reached the client before the API finished.
async fn fake_api(release: Option<oneshot::Receiver<()>>) -> (String, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let release = Arc::new(Mutex::new(release));
    let s = seen.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (seen, release) = (s.clone(), release.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let (seen, release) = (seen.clone(), release.clone());
                    async move {
                        let (parts, body) = req.into_parts();
                        let body =
                            String::from_utf8(body.collect().await.unwrap().to_bytes().to_vec())
                                .unwrap();
                        *seen.lock().unwrap() = Seen {
                            path: parts.uri.to_string(),
                            headers: parts.headers,
                            body,
                        };
                        let (mut tx, chan) = Channel::<Bytes, Infallible>::new(4);
                        let wait = release.lock().unwrap().take();
                        tokio::spawn(async move {
                            let _ = tx.send_data(Bytes::from("event: one\ndata: {}\n\n")).await;
                            if let Some(rx) = wait {
                                let _ = rx.await;
                            }
                            let _ = tx.send_data(Bytes::from("event: two\ndata: {}\n\n")).await;
                        });
                        let resp = Response::builder()
                            .header("content-type", "text/event-stream")
                            .header("connection", "close, x-internal")
                            .header("x-internal", "hop")
                            .body(chan)
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (format!("http://{addr}"), seen)
}

async fn start_veil(upstream: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = veil_learn::Proxy::new(upstream).unwrap();
    tokio::spawn(veil_learn::serve(listener, proxy));
    format!("http://{addr}")
}

fn client() -> Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>> {
    Client::builder(TokioExecutor::new()).build_http()
}

fn post(url: &str, body: impl Into<Bytes>) -> Request<Full<Bytes>> {
    Request::post(url)
        .header("x-api-key", "test-key")
        .header("content-type", "application/json")
        .header("connection", "x-secret-hop")
        .header("x-secret-hop", "drop me")
        .body(Full::new(body.into()))
        .unwrap()
}

fn aws() -> String {
    format!("AKIA{}", "IOSFODNN7EXAMPLE")
}

#[tokio::test]
async fn secrets_are_redacted_before_they_leave() {
    let (api, seen) = fake_api(None).await;
    let veil = start_veil(&format!("{api}/base")).await;
    let body = format!(
        r#"{{"messages":[{{"role":"user","content":"deploy with {}"}}]}}"#,
        aws()
    );
    let resp = client()
        .request(post(&format!("{veil}/v1/messages?beta=true"), body))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["via"], "1.1 veil");
    assert!(
        !resp.headers().contains_key("x-internal"),
        "a hop-by-hop header named by Connection reached the client"
    );
    resp.into_body().collect().await.unwrap();

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.body,
        r#"{"messages":[{"role":"user","content":"deploy with [REDACTED:aws_access_key]"}]}"#
    );
    assert_eq!(seen.path, "/base/v1/messages?beta=true");
    assert_eq!(
        seen.headers["x-api-key"], "test-key",
        "the agent's own credentials must still reach the API"
    );
    assert_eq!(seen.headers["content-length"], seen.body.len().to_string());
    assert!(!seen.headers.contains_key("x-secret-hop"));
}

#[tokio::test]
async fn the_answer_streams_through() {
    let (release, wait) = oneshot::channel();
    let (api, _) = fake_api(Some(wait)).await;
    let veil = start_veil(&api).await;
    let resp = client()
        .request(post(&format!("{veil}/stream"), "{}"))
        .await
        .unwrap();
    let mut body = resp.into_body();
    // The first event arrives while the API is still holding the second.
    let first = tokio::time::timeout(Duration::from_secs(5), body.frame())
        .await
        .expect("first event was held back")
        .unwrap()
        .unwrap();
    assert_eq!(first.into_data().unwrap(), "event: one\ndata: {}\n\n");
    release.send(()).unwrap();
    let rest = body.collect().await.unwrap().to_bytes();
    assert_eq!(rest, "event: two\ndata: {}\n\n");
}

#[tokio::test]
async fn what_cannot_be_checked_is_not_sent() {
    let (api, seen) = fake_api(None).await;
    let veil = start_veil(&api).await;

    let resp = client()
        .request(post(&veil, vec![0xff, 0xfe, 0x00]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = client()
        .request(post(&veil, r#"{"content":"\u0041KIA", }"#))
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        400,
        "JSON that does not parse must not be forwarded"
    );
    let resp = client()
        .request(post(&veil, vec![b'a'; veil_learn::MAX_BODY + 1]))
        .await
        .unwrap();
    assert_eq!(resp.status(), 413);
    assert_eq!(
        seen.lock().unwrap().body,
        "",
        "a refused request reached the API"
    );
}

#[tokio::test]
async fn a_dead_upstream_is_a_502() {
    let veil = start_veil("http://127.0.0.1:1").await;
    let resp = client().request(post(&veil, "{}")).await.unwrap();
    assert_eq!(resp.status(), 502);
}
