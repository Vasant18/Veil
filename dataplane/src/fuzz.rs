//! Seeded random tests of everything that reads hostile input: request
//! bodies, streamed answers, MCP messages and event streams. Each checks an
//! invariant, not just that nothing panics: above all, that once VEIL has
//! redacted, no secret is left in what it sends, wherever the secret was
//! split.
//!
//! VEIL_FUZZ_ITERS=20000 cargo test fuzz    # longer runs
//! VEIL_FUZZ_SEED=7 cargo test fuzz         # another sequence

use serde_json::{Value, json};

use crate::detect::{self, Policy};
use crate::holdback::{Holdback, Text};
use crate::inspect::{self, Format};
use crate::rewrite::Rewriter;

struct Rng(u64);

impl Rng {
    fn new(salt: u64) -> Rng {
        let seed = std::env::var("VEIL_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);
        Rng((seed ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15)) | 1)
    }
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

fn iters(default: usize) -> usize {
    std::env::var("VEIL_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

/// The secrets the generators plant, and a part of each that must never
/// be seen once VEIL has redacted.
fn secrets() -> Vec<(String, String)> {
    let aws = detect::tests::aws();
    let gh = format!("ghp_{}", "a1B2".repeat(9));
    let ant = format!("sk-ant-api03-{}", "Zq9".repeat(10));
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAfuzzkeymaterial\n-----END RSA PRIVATE KEY-----".to_string();
    vec![
        (aws.clone(), aws),
        (gh.clone(), gh),
        (ant.clone(), ant),
        (pem, "fuzzkeymaterial".into()),
    ]
}

fn leaks(out: &str) -> Option<String> {
    secrets()
        .into_iter()
        .map(|(_, tell)| tell)
        .find(|t| out.contains(t.as_str()))
}

/// text is words and oddities, with a secret now and then, set off by
/// spaces as text has them.
fn text(rng: &mut Rng, words: usize) -> String {
    let odd = [
        "é",
        "中文",
        "👨\u{200D}👩",
        "\u{200B}",
        "\u{E0041}",
        "\"",
        "\\",
        "\n",
        "\t",
        "{",
        "}",
        "[]",
        "AKIA",
        "-----BEGIN",
        "1234",
        "\u{FEFF}",
        "data:",
        "\r\n\r\n",
        "%",
        "\u{FFFD}",
    ];
    let plain = [
        "the", "file", "says", "run", "cargo", "build", "ok", "key", "is", "then", "a", "page",
    ];
    let secrets = secrets();
    let mut out = String::new();
    for _ in 0..words {
        let w = match rng.below(10) {
            0 => secrets[rng.below(secrets.len())].0.clone(),
            1 | 2 => rng.pick(&odd).to_string(),
            _ => rng.pick(&plain).to_string(),
        };
        out.push_str(&w);
        out.push(' ');
    }
    out
}

fn value(rng: &mut Rng, depth: usize) -> Value {
    match if depth == 0 {
        rng.below(3)
    } else {
        rng.below(6)
    } {
        0 => {
            let n = 1 + rng.below(12);
            Value::String(text(rng, n))
        }
        1 => json!(rng.next() as i64 % 1_000_000),
        2 => rng
            .pick(&[json!(true), json!(null), json!(1.5e300), json!(-0.0)])
            .clone(),
        3 => {
            let n = rng.below(4);
            Value::Array((0..n).map(|_| value(rng, depth - 1)).collect())
        }
        _ => {
            let keys = [
                "content",
                "text",
                "type",
                "role",
                "model",
                "input",
                "arguments",
                "path",
                "x",
            ];
            let mut m = serde_json::Map::new();
            for _ in 0..rng.below(4) {
                let k = if rng.chance(10) {
                    text(rng, 1)
                } else {
                    rng.pick(&keys).to_string()
                };
                m.insert(k, value(rng, depth - 1));
            }
            Value::Object(m)
        }
    }
}

/// body is a request as an agent sends one, or something like it.
fn body(rng: &mut Rng) -> Value {
    let block = |rng: &mut Rng| match rng.below(3) {
        0 => json!({"type": "text", "text": text(rng, 8)}),
        1 => json!({"type": "tool_use", "id": "t1", "name": "read", "input": value(rng, 2)}),
        _ => json!({"type": "tool_result", "tool_use_id": "t1", "content": text(rng, 20)}),
    };
    let mut messages = Vec::new();
    for i in 0..1 + rng.below(4) {
        let mut content = Vec::new();
        for _ in 0..1 + rng.below(3) {
            content.push(block(rng));
        }
        let role = if i % 2 == 0 { "user" } else { "assistant" };
        messages.push(json!({"role": role, "content": content}));
    }
    let system = text(rng, 6);
    let mut b =
        json!({"model": "claude-opus-5", "max_tokens": 64, "system": system, "messages": messages});
    if rng.chance(30) {
        let (description, schema) = (text(rng, 6), value(rng, 2));
        b["tools"] = json!([{"name": "t", "description": description, "input_schema": schema}]);
    }
    b
}

/// split cuts bytes at random places, inside UTF-8 sequences too.
fn split(rng: &mut Rng, bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let most = if rng.chance(50) { 8 } else { 200 };
        let n = 1 + rng.below(most);
        let end = (at + n).min(bytes.len());
        out.push(bytes[at..end].to_vec());
        at = end;
    }
    out
}

#[test]
fn fuzz_inspect_leaves_no_secret_and_sends_json_it_can_read() {
    let mut rng = Rng::new(1);
    for i in 0..iters(400) {
        let format = *rng.pick(&[None, Some(Format::Anthropic), Some(Format::Openai)]);
        let raw = match rng.below(10) {
            0 => (0..rng.below(300))
                .map(|_| rng.next() as u8)
                .collect::<Vec<u8>>(),
            1 => text(&mut rng, 20).into_bytes(),
            _ => {
                let mut s = body(&mut rng).to_string();
                if rng.chance(10) {
                    s.insert(0, '\u{FEFF}');
                }
                if rng.chance(10) {
                    s = s.replace(':', " :\n ");
                }
                s.into_bytes()
            }
        };
        let ct = *rng.pick(&[
            None,
            Some("application/json"),
            Some("text/plain"),
            Some("Application/JSON; charset=utf-8"),
        ]);
        let Ok(insp) = inspect::inspect(format, &raw, ct, &Policy::default()) else {
            continue; // refused: nothing is sent
        };
        let sent = insp.enforced.unwrap_or_else(|| raw.clone());
        let text = String::from_utf8_lossy(&sent);
        if let Some(t) = leaks(&text) {
            panic!("case {i}: {t} left in what is sent:\n{text}");
        }
        if serde_json::from_slice::<Value>(&raw).is_ok() {
            assert!(
                serde_json::from_slice::<Value>(&sent).is_ok(),
                "case {i}: JSON in, not JSON out"
            );
        }
    }
}

/// stream is an answer's events, Anthropic or OpenAI, with the text cut into
/// deltas at random places, and a tool call whose JSON may escape letters.
fn stream(rng: &mut Rng, format: Format) -> (Vec<u8>, String) {
    let answer = text(rng, 30);
    let mut deltas = Vec::new();
    let mut rest = answer.as_str();
    while !rest.is_empty() {
        let mut n = (1 + rng.below(20)).min(rest.len());
        while !rest.is_char_boundary(n) {
            n += 1;
        }
        deltas.push(&rest[..n]);
        rest = &rest[n..];
    }
    let mut tool = json!({"cmd": text(rng, 6)}).to_string();
    if rng.chance(30) {
        tool = tool.replacen("AKIA", "\\u0041KIA", 1);
    }
    let mut out = String::new();
    let mut ev = |e: Value| out.push_str(&format!("data: {e}\n\n"));
    match format {
        Format::Anthropic => {
            ev(
                json!({"type": "message_start", "message": {"model": "m", "usage": {"input_tokens": 1}}}),
            );
            ev(
                json!({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
            );
            for d in &deltas {
                ev(
                    json!({"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": d}}),
                );
            }
            ev(json!({"type": "content_block_stop", "index": 0}));
            ev(
                json!({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "t", "name": "run", "input": {}}}),
            );
            let mut at = 0;
            while at < tool.len() {
                let mut end = (at + 1 + rng.below(9)).min(tool.len());
                while !tool.is_char_boundary(end) {
                    end += 1;
                }
                ev(
                    json!({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": &tool[at..end]}}),
                );
                at = end;
            }
            ev(json!({"type": "content_block_stop", "index": 1}));
            ev(
                json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 9}}),
            );
            ev(json!({"type": "message_stop"}));
        }
        Format::Openai => {
            for d in &deltas {
                ev(json!({"choices": [{"index": 0, "delta": {"content": d}}]}));
            }
            ev(json!({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}));
            out.push_str("data: [DONE]\n\n");
        }
    }
    (out.into_bytes(), answer)
}

#[test]
fn fuzz_streamed_answers_never_leak_a_secret_however_they_are_cut() {
    let mut rng = Rng::new(2);
    for i in 0..iters(300) {
        let format = *rng.pick(&[Format::Anthropic, Format::Openai]);
        let (bytes, _) = stream(&mut rng, format);
        let mut r = Rewriter::new(format, Policy::default());
        let mut sent = Vec::new();
        for chunk in split(&mut rng, &bytes) {
            sent.extend(r.feed(&chunk).unwrap_or_else(|e| panic!("case {i}: {e}")));
        }
        sent.extend(r.finish());
        let sent = String::from_utf8(sent).unwrap_or_else(|_| panic!("case {i}: not UTF-8"));
        // What the agent assembles: the texts and the tool input, decoded.
        let mut assembled = String::new();
        for line in sent.lines() {
            let Some(data) = line.strip_prefix("data: ") else {
                continue;
            };
            if data == "[DONE]" {
                continue;
            }
            let v: Value = serde_json::from_str(data)
                .unwrap_or_else(|e| panic!("case {i}: an event that is not JSON: {e}: {data}"));
            for s in [
                &v["delta"]["text"],
                &v["delta"]["partial_json"],
                &v["choices"][0]["delta"]["content"],
            ] {
                if let Some(s) = s.as_str() {
                    assembled.push_str(s);
                }
            }
        }
        let decoded = assembled.replace("\\u0041", "A");
        if let Some(t) = leaks(&sent).or_else(|| leaks(&decoded)) {
            panic!("case {i}: {t} reached the agent:\n{assembled}");
        }
    }
}

#[test]
fn fuzz_the_holdback_never_lets_a_secret_out() {
    let mut rng = Rng::new(3);
    for i in 0..iters(500) {
        let kind = if rng.chance(50) {
            Text::Prose
        } else {
            Text::Json
        };
        let mut h = Holdback::new(Policy::default(), kind);
        let whole = text(&mut rng, 25);
        let mut out = String::new();
        let mut rest = whole.as_str();
        while !rest.is_empty() {
            let mut n = (1 + rng.below(12)).min(rest.len());
            while !rest.is_char_boundary(n) {
                n += 1;
            }
            out.push_str(&h.push(&rest[..n]));
            rest = &rest[n..];
        }
        out.push_str(&h.finish());
        if let Some(t) = leaks(&out) {
            panic!("case {i}: {t} got out of the holdback:\n{out}");
        }
    }
}

#[test]
fn fuzz_detection_on_any_text() {
    let mut rng = Rng::new(4);
    for _ in 0..iters(2000) {
        let s: String = if rng.chance(50) {
            text(&mut rng, 10)
        } else {
            (0..rng.below(60))
                .filter_map(|_| char::from_u32(rng.below(0x2FFFF) as u32))
                .collect()
        };
        let clean = detect::scrub(&s);
        assert!(leaks(&clean).is_none(), "{clean}");
        let _ = detect::strip_invisible(&s);
    }
}

fn guard() -> (crate::mcp::Guard, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pins = dir.path().join("pins.json");
    let cfg = crate::config::Config::parse(&format!(
        "[mcp]\npins = {:?}\n[[mcp.rules]]\nname = \"r\"\nwhen = 'tool == \"write\" && !args.path.startsWith(\"src/\")'\naction = \"deny\"\n",
        pins.to_str().unwrap()
    ))
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (audit, _w) = rt
        .block_on(async {
            crate::audit::Audit::start(dir.path().join("a.jsonl").to_str().unwrap())
        })
        .unwrap();
    std::mem::forget(rt);
    (
        crate::mcp::Guard::new("fs", "stdio", cfg.mcp, cfg.detect, cfg.mode, audit),
        dir,
    )
}

#[test]
fn fuzz_mcp_messages_in_both_directions() {
    use crate::mcp::{Call, Out};
    let mut rng = Rng::new(5);
    let (g, _dir) = guard();
    let methods = [
        "tools/call",
        "tools/list",
        "initialize",
        "sampling/createMessage",
        "notifications/x",
    ];
    for i in 0..iters(400) {
        let mut msg = json!({"jsonrpc": "2.0"});
        if rng.chance(80) {
            msg["id"] = json!(rng.below(5));
        }
        if rng.chance(70) {
            msg["method"] = json!(rng.pick(&methods));
            msg["params"] =
                json!({"name": rng.pick(&["write", "read", "t"]), "arguments": value(&mut rng, 3)});
        } else if rng.chance(50) {
            msg["result"] = if rng.chance(50) {
                json!({"tools": [{"name": "t", "description": text(&mut rng, 8)}]})
            } else {
                json!({"content": [{"type": "text", "text": text(&mut rng, 15)}]})
            };
        } else {
            msg = value(&mut rng, 3);
        }
        let raw = if rng.chance(5) {
            b"{not json".to_vec()
        } else {
            msg.to_string().into_bytes()
        };
        let (out, call) = g.from_agent(&raw);
        if let Out::Send(b) | Out::Reply(b) = &out {
            let v: Value = serde_json::from_slice(b)
                .unwrap_or_else(|e| panic!("case {i}: not JSON to the server: {e}"));
            if v["method"] == "tools/call"
                && let Some(t) = leaks(&v["params"]["arguments"].to_string())
            {
                panic!(
                    "case {i}: {t} went to the server: {}",
                    v["params"]["arguments"]
                );
            }
        }
        let list = Call {
            id: json!(1),
            method: "tools/list".into(),
            tool: None,
        };
        let answered = call.or(if rng.chance(50) { Some(list) } else { None });
        if let Out::Send(b) | Out::Reply(b) = g.from_server(&raw, answered.as_ref()) {
            let v: Value = serde_json::from_slice(&b)
                .unwrap_or_else(|e| panic!("case {i}: not JSON to the agent: {e}"));
            if let Some(t) = leaks(&v.to_string()) {
                panic!("case {i}: {t} went to the agent: {v}");
            }
        }
    }
}

#[test]
fn fuzz_mcp_event_streams() {
    let mut rng = Rng::new(6);
    let (g, _dir) = guard();
    let g = std::sync::Arc::new(g);
    let fields = [
        "data: ", "data:", "id: ", "event: ", "retry: ", ": ", "x: ", "",
    ];
    let ends = ["\n", "\r\n", "\r", "\n\n", "\r\r", "\r\n\r\n"];
    for i in 0..iters(300) {
        let mut s = String::new();
        if rng.chance(10) {
            s.push('\u{FEFF}');
        }
        for _ in 0..rng.below(12) {
            s.push_str(rng.pick::<&str>(&fields));
            s.push_str(&if rng.chance(50) {
                json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": text(&mut rng, 5)}}).to_string()
            } else {
                text(&mut rng, 3)
            });
            s.push_str(rng.pick::<&str>(&ends));
        }
        let mut ev = crate::mcp_http::Events::new(g.clone(), None);
        let mut out = Vec::new();
        for chunk in split(&mut rng, s.as_bytes()) {
            out.extend(ev.feed(&chunk).unwrap_or_else(|e| panic!("case {i}: {e}")));
        }
        out.extend(ev.finish());
        let out = String::from_utf8(out).unwrap_or_else(|_| panic!("case {i}: not UTF-8"));
        assert!(
            !out.contains('\r'),
            "case {i}: a CR reached the agent: {out:?}"
        );
        for line in out.split('\n') {
            let known = line.is_empty()
                || ["data: ", "id: ", "event: ", "retry: "]
                    .iter()
                    .any(|f| line.starts_with(f));
            assert!(known, "case {i}: a line VEIL did not write: {line:?}");
            if let Some(data) = line.strip_prefix("data: ") {
                serde_json::from_str::<Value>(data)
                    .unwrap_or_else(|e| panic!("case {i}: unchecked data {data:?}: {e}"));
            }
        }
    }
}

#[test]
fn fuzz_the_answer_watcher() {
    let mut rng = Rng::new(7);
    for _ in 0..iters(400) {
        let format = *rng.pick(&[None, Some(Format::Anthropic), Some(Format::Openai)]);
        let ct = *rng.pick(&[Some("text/event-stream"), Some("application/json"), None]);
        let bytes = if rng.chance(50) {
            stream(&mut rng, format.unwrap_or(Format::Anthropic)).0
        } else {
            (0..rng.below(500)).map(|_| rng.next() as u8).collect()
        };
        let mut w = crate::answer::Watcher::new(format, ct, Policy::default());
        for chunk in split(&mut rng, &bytes) {
            w.feed(&chunk);
        }
        let _ = w.end(rng.chance(50), None);
    }
}
