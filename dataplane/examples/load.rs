//! How much time VEIL adds. The same requests go to a fake model API
//! direct, then through the veil binary in enforce mode, and the difference
//! is VEIL's.
//!
//!   cargo build --release -p veil && cargo run --release -p veil --example load
//!
//! LOAD_REQUESTS (default 4000) and LOAD_CONCURRENCY (16) set the size.

use std::convert::Infallible;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::channel::Channel;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;
use tokio::net::TcpListener;

const ANSWER: &str = r#"{"id":"m","type":"message","role":"assistant","model":"claude-opus-5","stop_reason":"end_turn","content":[{"type":"text","text":"Done. The tests pass and the change is in src/lib.rs."}],"usage":{"input_tokens":120,"output_tokens":14}}"#;

/// A streamed answer of this many text deltas.
const DELTAS: usize = 200;

fn env(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// upstream answers at once: a JSON answer, or with `"stream":true` in the
/// request, an event stream.
async fn upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(|req: Request<Incoming>| async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let streamed = body.windows(13).any(|w| w == b"\"stream\":true");
                    let resp = if streamed {
                        let mut events = vec![
                            json!({"type": "message_start", "message": {"model": "claude-opus-5", "usage": {"input_tokens": 120}}}),
                            json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
                        ];
                        for i in 0..DELTAS {
                            events.push(json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": format!("word{i} ")}}));
                        }
                        events.push(json!({"type": "content_block_stop", "index": 0}));
                        events.push(json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 200}}));
                        events.push(json!({"type": "message_stop"}));
                        let (mut tx, body) = Channel::<Bytes, Infallible>::new(16);
                        tokio::spawn(async move {
                            for e in events {
                                if tx
                                    .send_data(Bytes::from(format!("event: x\ndata: {e}\n\n")))
                                    .await
                                    .is_err()
                                {
                                    return;
                                }
                            }
                        });
                        Response::builder()
                            .header("content-type", "text/event-stream")
                            .body(body.boxed())
                            .unwrap()
                    } else {
                        Response::builder()
                            .header("content-type", "application/json")
                            .body(
                                Full::new(Bytes::from(ANSWER))
                                    .map_err(|n| match n {})
                                    .boxed(),
                            )
                            .unwrap()
                    };
                    Ok::<_, Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    url
}

fn small() -> String {
    json!({"model": "claude-opus-5", "max_tokens": 256, "messages": [{"role": "user", "content": "Summarise the change in src/lib.rs in one sentence, and say whether the tests pass."}]}).to_string()
}

/// large is a long agent conversation: tool calls, tool results of real
/// size, and a key in one of them, about 200 KB.
fn large(streamed: bool) -> String {
    let file = "fn main() {\n    let config = load(\"veil.toml\").expect(\"config\");\n    serve(config);\n}\n// The proxy reads every request whole before it forwards it.\n".repeat(60);
    let mut messages =
        vec![json!({"role": "user", "content": "Find why the build fails and fix it."})];
    for i in 0..24 {
        messages.push(json!({"role": "assistant", "content": [{"type": "tool_use", "id": format!("t{i}"), "name": "read_file", "input": {"path": format!("src/m{i}.rs")}}]}));
        let mut text = file.clone();
        if i == 7 {
            text.push_str(&format!(
                "const KEY: &str = \"AKIA{}\";\n",
                "IOSFODNN7EXAMPLE"
            ));
        }
        messages.push(json!({"role": "user", "content": [{"type": "tool_result", "tool_use_id": format!("t{i}"), "content": text}]}));
    }
    json!({"model": "claude-opus-5", "max_tokens": 1024, "stream": streamed, "system": "You are a careful engineer.", "messages": messages}).to_string()
}

struct Run {
    total: Vec<Duration>,
    first: Vec<Duration>,
    wall: Duration,
}

async fn run(url: &str, body: &str, n: usize, c: usize) -> Run {
    let client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(c)
        .build_http();
    let body = Bytes::from(body.to_string());
    let send = |client: Client<HttpConnector, Full<Bytes>>, url: String, body: Bytes| async move {
        let req = Request::post(format!("{url}/v1/messages"))
            .header("x-api-key", "load-test-key")
            .header("content-type", "application/json")
            .body(Full::new(body))
            .unwrap();
        let start = Instant::now();
        let resp = client.request(req).await.expect("request");
        assert!(resp.status().is_success(), "status {}", resp.status());
        let mut body = resp.into_body();
        let mut first = None;
        while let Some(frame) = body.frame().await {
            frame.expect("body");
            first.get_or_insert_with(|| start.elapsed());
        }
        (start.elapsed(), first.unwrap_or_default())
    };
    // Warm up: connections open, caches filled.
    for _ in 0..c * 4 {
        send(client.clone(), url.to_string(), body.clone()).await;
    }
    let start = Instant::now();
    let mut workers = Vec::new();
    for w in 0..c {
        let (client, url, body) = (client.clone(), url.to_string(), body.clone());
        let share = n / c + usize::from(w < n % c);
        workers.push(tokio::spawn(async move {
            let mut out = Vec::with_capacity(share);
            for _ in 0..share {
                out.push(send(client.clone(), url.clone(), body.clone()).await);
            }
            out
        }));
    }
    let mut total = Vec::with_capacity(n);
    let mut first = Vec::with_capacity(n);
    for w in workers {
        for (t, f) in w.await.unwrap() {
            total.push(t);
            first.push(f);
        }
    }
    total.sort();
    first.sort();
    Run {
        total,
        first,
        wall: start.elapsed(),
    }
}

fn pct(v: &[Duration], q: f64) -> f64 {
    v[((v.len() - 1) as f64 * q).round() as usize].as_secs_f64() * 1000.0
}

fn start_veil(upstream: &str) -> (Child, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let cfg = dir.path().join("veil.toml");
    std::fs::write(
        &cfg,
        format!(
            "listen = \"127.0.0.1:{port}\"\naudit = {:?}\n[[routes]]\nprefix = \"/\"\nupstream = {upstream:?}\nformat = \"anthropic\"\n",
            dir.path().join("audit.jsonl").to_str().unwrap()
        ),
    )
    .unwrap();
    let bin = std::env::var("VEIL_BIN")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/../target/release/veil").into());
    let mut child = Command::new(&bin)
        .arg("-c")
        .arg(&cfg)
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("start {bin}: {e} (build it: cargo build --release -p veil)"));
    let url = format!("http://127.0.0.1:{port}");
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return (child, url, dir);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("veil did not start");
}

#[tokio::main]
async fn main() {
    let (n, c) = (env("LOAD_REQUESTS", 4000), env("LOAD_CONCURRENCY", 16));
    let up = upstream().await;
    let (mut veil, via, _dir) = start_veil(&up);
    let up = Arc::new(up);
    println!("{n} requests per row, {c} at a time, enforce mode; times in ms\n");
    println!("| request | path | p50 | p99 | req/s | first byte p50 | added p50 | added p99 |");
    println!("|---|---|---|---|---|---|---|---|");
    let cases = [
        ("1 KB, JSON answer", small()),
        ("200 KB with a key, JSON answer", large(false)),
        ("200 KB with a key, streamed answer", large(true)),
    ];
    for (name, body) in cases {
        let direct = run(&up, &body, n, c).await;
        let through = run(&via, &body, n, c).await;
        for (path, r) in [("direct", &direct), ("through VEIL", &through)] {
            let rps = r.total.len() as f64 / r.wall.as_secs_f64();
            let added = if path == "direct" {
                ("".into(), "".into())
            } else {
                (
                    format!("{:.2}", pct(&r.total, 0.5) - pct(&direct.total, 0.5)),
                    format!("{:.2}", pct(&r.total, 0.99) - pct(&direct.total, 0.99)),
                )
            };
            println!(
                "| {name} | {path} | {:.2} | {:.2} | {rps:.0} | {:.2} | {} | {} |",
                pct(&r.total, 0.5),
                pct(&r.total, 0.99),
                pct(&r.first, 0.5),
                added.0,
                added.1
            );
        }
    }
    let _ = veil.kill();
    let _ = veil.wait();
}
