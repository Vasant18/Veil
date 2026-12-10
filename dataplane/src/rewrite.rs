//! Rewriting answers in enforce mode, so a secret the model writes never
//! reaches the agent.
//!
//! A streamed answer is rewritten event by event. Text and tool-call
//! fragments go through a Holdback per content block; every other event
//! passes as it came. When a block ends, whatever was held is sent as one
//! more fragment just before the end. Thinking blocks pass untouched:
//! Claude signs them and checks the signature when the agent sends them
//! back, so an edited one would break the conversation.
//!
//! A plain JSON answer is read whole, redacted string by string, and sent
//! re-encoded.

use std::collections::HashMap;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;
use serde_json::{Value, json};

use crate::answer::{MAX_JSON, Summary, Watcher};
use crate::detect::{Hit, Policy, Scanner};
use crate::holdback::{Holdback, Text};
use crate::inspect::Format;

/// An event that does not end within this many bytes stops the stream.
const MAX_EVENT: usize = 4 << 20;

struct Block {
    hold: Holdback,
    /// The field the fragments arrive in, to send the held rest the same way.
    field: &'static str,
}

/// Rewriter takes the bytes of a server-sent event stream and returns the
/// bytes to send on.
pub struct Rewriter {
    format: Format,
    policy: Policy,
    buf: Vec<u8>,
    blocks: HashMap<String, Block>,
    /// Field values copied into flushed OpenAI chunks (id, model, created).
    openai_head: serde_json::Map<String, Value>,
    pub redacted: Vec<Hit>,
}

impl Rewriter {
    pub fn new(format: Format, policy: Policy) -> Self {
        Rewriter {
            format,
            policy,
            buf: Vec::new(),
            blocks: HashMap::new(),
            openai_head: Default::default(),
            redacted: Vec::new(),
        }
    }

    /// feed returns what can go on now. An error means the stream cannot be
    /// checked any more and must stop.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some((end, sep)) = event_end(&self.buf) {
            let event: Vec<u8> = self.buf.drain(..end + sep).collect();
            self.event(&event[..end], &event, &mut out);
        }
        if self.buf.len() > MAX_EVENT {
            return Err(format!(
                "an event in the answer passed {} MiB without ending",
                MAX_EVENT >> 20
            ));
        }
        Ok(out)
    }

    /// finish sends what is still held when the stream ends without
    /// closing its blocks.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.buf);
        for key in self.blocks.keys().cloned().collect::<Vec<_>>() {
            self.flush(&key, &mut out);
        }
        out
    }

    fn event(&mut self, body: &[u8], whole: &[u8], out: &mut Vec<u8>) {
        let text = String::from_utf8_lossy(body);
        let mut other = Vec::new();
        let mut data = String::new();
        for line in text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)) {
            match line.strip_prefix("data:") {
                Some(d) => {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    data.push_str(d.strip_prefix(' ').unwrap_or(d));
                }
                None => other.push(line.to_string()),
            }
        }
        if data == "[DONE]" {
            for key in self.blocks.keys().cloned().collect::<Vec<_>>() {
                self.flush(&key, out);
            }
            out.extend_from_slice(whole);
            return;
        }
        let Ok(mut v) = serde_json::from_str::<Value>(&data) else {
            out.extend_from_slice(whole);
            return;
        };
        let changed = match self.format {
            Format::Anthropic => self.anthropic(&mut v, out),
            Format::Openai => self.openai(&mut v, out),
        };
        match changed {
            Some(true) => write_event(out, &other, &v),
            Some(false) => out.extend_from_slice(whole),
            None => {} // nothing left to send in this event
        }
    }

    /// anthropic handles one event. Some(true): send the rewritten event,
    /// Some(false): send it as it came, None: drop it.
    fn anthropic(&mut self, v: &mut Value, out: &mut Vec<u8>) -> Option<bool> {
        let index = v["index"].as_u64().map(|i| i.to_string());
        match v["type"].as_str() {
            Some("content_block_start") => {
                let (Some(i), ty) = (index, v["content_block"]["type"].as_str()) else {
                    return Some(false);
                };
                let (text, field) = match ty {
                    Some("text") => (Text::Prose, "text"),
                    Some("tool_use" | "server_tool_use") => (Text::Json, "partial_json"),
                    _ => return Some(false), // thinking and the rest pass untouched
                };
                self.blocks.insert(
                    i,
                    Block {
                        hold: Holdback::new(self.policy, text),
                        field,
                    },
                );
                Some(false)
            }
            Some("content_block_delta") => {
                let Some(block) = self.blocks.get_mut(&index?) else {
                    return Some(false);
                };
                let Some(Value::String(fragment)) =
                    v.get_mut("delta").and_then(|d| d.get_mut(block.field))
                else {
                    return Some(false);
                };
                *fragment = block.hold.push(fragment);
                if fragment.is_empty() {
                    return None;
                }
                Some(true)
            }
            Some("content_block_stop") => {
                if let Some(i) = index {
                    self.flush(&i, out);
                }
                Some(false)
            }
            _ => Some(false),
        }
    }

    fn openai(&mut self, v: &mut Value, out: &mut Vec<u8>) -> Option<bool> {
        for key in ["id", "object", "created", "model"] {
            if let Some(x) = v.get(key) {
                self.openai_head.insert(key.to_string(), x.clone());
            }
        }
        // Only fields that are there are touched: indexing a missing one
        // would add it, and the last chunk often has no choices at all.
        let Some(choices) = v.get_mut("choices").and_then(Value::as_array_mut) else {
            return Some(false);
        };
        let policy = self.policy;
        let mut changed = false;
        let mut finished = Vec::new();
        // Every choice: with n > 1 each is its own answer, held apart.
        for (pos, choice) in choices.iter_mut().enumerate() {
            let c = choice
                .get("index")
                .and_then(Value::as_u64)
                .unwrap_or(pos as u64);
            if choice.get("finish_reason").is_some_and(Value::is_string) {
                finished.push(c);
            }
            let Some(delta) = choice.get_mut("delta").and_then(Value::as_object_mut) else {
                continue;
            };
            if let Some(Value::String(fragment)) = delta.get_mut("content") {
                let block = self
                    .blocks
                    .entry(format!("{c}:content"))
                    .or_insert_with(|| Block {
                        hold: Holdback::new(policy, Text::Prose),
                        field: "content",
                    });
                *fragment = block.hold.push(fragment);
                changed = true;
            }
            for (n, call) in delta
                .get_mut("tool_calls")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
                .enumerate()
            {
                let k = call
                    .get("index")
                    .and_then(Value::as_u64)
                    .unwrap_or(n as u64);
                let Some(Value::String(fragment)) = call
                    .get_mut("function")
                    .and_then(|f| f.get_mut("arguments"))
                else {
                    continue;
                };
                let block = self
                    .blocks
                    .entry(format!("{c}:tool:{k}"))
                    .or_insert_with(|| Block {
                        hold: Holdback::new(policy, Text::Json),
                        field: "arguments",
                    });
                *fragment = block.hold.push(fragment);
                changed = true;
            }
        }
        // A choice's held rest goes out before the chunk that ends it.
        for c in finished {
            let prefix = format!("{c}:");
            for key in self
                .blocks
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned()
                .collect::<Vec<_>>()
            {
                self.flush(&key, out);
            }
        }
        Some(changed)
    }

    /// flush sends what a block still holds, as one more fragment.
    fn flush(&mut self, key: &str, out: &mut Vec<u8>) {
        let Some(mut block) = self.blocks.remove(key) else {
            return;
        };
        let rest = block.hold.finish();
        self.redacted.append(&mut block.hold.redacted);
        if rest.is_empty() {
            return;
        }
        let v = match self.format {
            Format::Anthropic => {
                let delta_type = if block.field == "text" {
                    "text_delta"
                } else {
                    "input_json_delta"
                };
                let index: u64 = key.parse().unwrap_or(0);
                write_event(
                    out,
                    &["event: content_block_delta".to_string()],
                    &json!({
                        "type": "content_block_delta", "index": index, "delta": {"type": delta_type, block.field: rest}
                    }),
                );
                return;
            }
            Format::Openai => {
                // Keys are "choice:content" and "choice:tool:index".
                let (choice, what) = key.split_once(':').unwrap_or(("0", key));
                let choice: u64 = choice.parse().unwrap_or(0);
                let delta = match what.strip_prefix("tool:") {
                    Some(k) => {
                        json!({"tool_calls": [{"index": k.parse::<u64>().unwrap_or(0), "function": {"arguments": rest}}]})
                    }
                    None => json!({"content": rest}),
                };
                let mut chunk = self.openai_head.clone();
                chunk.insert(
                    "choices".into(),
                    json!([{"index": choice, "delta": delta, "finish_reason": null}]),
                );
                Value::Object(chunk)
            }
        };
        write_event(out, &[], &v);
    }
}

/// event_end finds the blank line that ends the first event: its offset
/// and the separator's length.
fn event_end(buf: &[u8]) -> Option<(usize, usize)> {
    (0..buf.len()).find_map(|i| {
        if buf[i..].starts_with(b"\n\n") {
            Some((i, 2))
        } else if buf[i..].starts_with(b"\r\n\r\n") {
            Some((i, 4))
        } else {
            None
        }
    })
}

fn write_event(out: &mut Vec<u8>, other: &[String], v: &Value) {
    for line in other.iter().filter(|l| !l.is_empty()) {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b"data: ");
    out.extend_from_slice(v.to_string().as_bytes());
    out.extend_from_slice(b"\n\n");
}

/// stop_event is the error event sent when a stream cannot be checked.
fn stop_event(format: Format, msg: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let v = json!({"type": "error", "error": {"type": "veil_refused", "message": format!("veil: {msg}")}});
    let name = match format {
        Format::Anthropic => vec!["event: error".to_string()],
        Format::Openai => vec![],
    };
    write_event(&mut out, &name, &v);
    out
}

/// redact_reply redacts a whole JSON answer, leaving thinking blocks as they
/// are. It returns the answer to send and what was redacted.
pub fn redact_reply(format: Format, body: &[u8], policy: &Policy) -> Option<(Vec<u8>, Vec<Hit>)> {
    let mut v: Value = serde_json::from_slice(body).ok()?;
    let mut scanner = Scanner::new(*policy);
    let mut hits = Vec::new();
    match format {
        Format::Anthropic => {
            for block in v["content"].as_array_mut().into_iter().flatten() {
                if matches!(
                    block["type"].as_str(),
                    Some("thinking" | "redacted_thinking")
                ) {
                    continue;
                }
                walk(block, &mut scanner, &mut hits);
            }
        }
        Format::Openai => {
            for choice in v["choices"].as_array_mut().into_iter().flatten() {
                walk(&mut choice["message"], &mut scanner, &mut hits);
            }
        }
    }
    Some((v.to_string().into_bytes(), hits))
}

fn walk(v: &mut Value, scanner: &mut Scanner, hits: &mut Vec<Hit>) {
    match v {
        Value::String(s) => {
            // Tool arguments in OpenAI answers are JSON inside a string.
            if let Ok(mut inner) = serde_json::from_str::<Value>(s)
                && (inner.is_object() || inner.is_array())
            {
                let before = hits.len();
                walk(&mut inner, scanner, hits);
                if hits.len() > before {
                    *s = inner.to_string();
                }
                return;
            }
            let (clean, found) = scanner.next(s);
            if let Some(clean) = clean {
                *s = clean;
                hits.extend(
                    found
                        .into_iter()
                        .filter(|h| s.contains(&crate::detect::marker(h.kind))),
                );
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|x| walk(x, scanner, hits)),
        Value::Object(map) => map.values_mut().for_each(|x| walk(x, scanner, hits)),
        _ => {}
    }
}

pin_project! {
    /// Rewritten is a streamed answer passed through a Rewriter. The Watcher
    /// sees the original bytes, so the audit log records what the model
    /// actually wrote.
    pub struct Rewritten<B, F: FnOnce(Summary)> {
        #[pin]
        inner: B,
        format: Format,
        rewriter: Rewriter,
        watcher: Option<Watcher>,
        done: Option<F>,
        // Bytes to send before the stream ends: the held rest, or a stop event.
        last: Option<Bytes>,
        over: bool,
    }

    impl<B, F: FnOnce(Summary)> PinnedDrop for Rewritten<B, F> {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            if let (Some(w), Some(done)) = (this.watcher.take(), this.done.take()) {
                let mut s = w.end(false, Some("the agent closed the connection before the answer ended".into()));
                s.redacted = this.rewriter.redacted.len();
                done(s);
            }
        }
    }
}

impl<B, F: FnOnce(Summary)> Rewritten<B, F> {
    pub fn new(inner: B, format: Format, policy: Policy, watcher: Watcher, done: F) -> Self {
        Rewritten {
            inner,
            format,
            rewriter: Rewriter::new(format, policy),
            watcher: Some(watcher),
            done: Some(done),
            last: None,
            over: false,
        }
    }
}

impl<B, F> Body for Rewritten<B, F>
where
    B: Body<Data = Bytes>,
    B::Error: std::fmt::Display,
    F: FnOnce(Summary),
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let mut this = self.project();
        loop {
            if let Some(last) = this.last.take() {
                return Poll::Ready(Some(Ok(Frame::data(last))));
            }
            if *this.over {
                if let (Some(w), Some(done)) = (this.watcher.take(), this.done.take()) {
                    let mut s = w.end(true, None);
                    s.redacted = this.rewriter.redacted.len();
                    done(s);
                }
                return Poll::Ready(None);
            }
            match this.inner.as_mut().poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(frame))) => {
                    let Some(data) = frame.data_ref() else {
                        continue;
                    }; // trailers are dropped
                    if let Some(w) = this.watcher.as_mut() {
                        w.feed(data);
                    }
                    match this.rewriter.feed(data) {
                        Ok(out) if out.is_empty() => continue,
                        Ok(out) => return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out))))),
                        Err(msg) => {
                            // What cannot be checked is not sent: end the stream here.
                            *this.last = Some(Bytes::from(stop_event(*this.format, &msg)));
                            *this.over = true;
                            if let (Some(w), Some(done)) = (this.watcher.take(), this.done.take()) {
                                let mut s = w.end(false, Some(msg));
                                s.redacted = this.rewriter.redacted.len();
                                done(s);
                            }
                        }
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    if let (Some(w), Some(done)) = (this.watcher.take(), this.done.take()) {
                        let mut s = w.end(false, Some(format!("the answer broke off: {e}")));
                        s.redacted = this.rewriter.redacted.len();
                        done(s);
                    }
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(None) => {
                    let rest = this.rewriter.finish();
                    if !rest.is_empty() {
                        *this.last = Some(Bytes::from(rest));
                    }
                    *this.over = true;
                }
            }
        }
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default() // rewriting changes the length
    }
}

/// The largest plain JSON answer enforce mode will read whole.
pub const MAX_REPLY: usize = MAX_JSON;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::tests::aws;

    fn sse(events: &[&str]) -> Vec<String> {
        events
            .iter()
            .map(|d| format!("event: x\ndata: {d}\n\n"))
            .collect()
    }

    /// run feeds chunks and returns the text and tool input the agent
    /// would assemble from the rewritten stream, and every chunk sent.
    fn run(format: Format, chunks: &[String]) -> (String, String, Vec<String>) {
        let mut r = Rewriter::new(format, Policy::default());
        let mut sent: Vec<String> = chunks
            .iter()
            .map(|c| String::from_utf8(r.feed(c.as_bytes()).unwrap()).unwrap())
            .collect();
        sent.push(String::from_utf8(r.finish()).unwrap());
        let (mut text, mut tool) = (String::new(), String::new());
        for ev in sent.concat().split("\n\n") {
            let Some(data) = ev.lines().find_map(|l| l.strip_prefix("data: ")) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(data) else {
                continue;
            };
            match format {
                Format::Anthropic => {
                    text += v["delta"]["text"].as_str().unwrap_or("");
                    tool += v["delta"]["partial_json"].as_str().unwrap_or("");
                }
                Format::Openai => {
                    let d = &v["choices"][0]["delta"];
                    text += d["content"].as_str().unwrap_or("");
                    for c in d["tool_calls"].as_array().into_iter().flatten() {
                        tool += c["function"]["arguments"].as_str().unwrap_or("");
                    }
                }
            }
        }
        (text, tool, sent)
    }

    #[test]
    fn anthropic_stream_is_redacted_across_events_and_network_reads() {
        let k = aws();
        let (a, b) = k.split_at(9);
        let events = sse(&[
            r#"{"type":"message_start","message":{"model":"claude-opus-5"}}"#,
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}"#,
            &format!(
                r#"{{"type":"content_block_delta","index":0,"delta":{{"type":"text_delta","text":"the key is {a}"}}}}"#
            ),
            &format!(
                r#"{{"type":"content_block_delta","index":0,"delta":{{"type":"text_delta","text":"{b}, keep it safe"}}}}"#
            ),
            r#"{"type":"content_block_stop","index":0}"#,
            r#"{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t","name":"deploy","input":{}}}"#,
            &format!(
                r#"{{"type":"content_block_delta","index":1,"delta":{{"type":"input_json_delta","partial_json":"{{\"key\": \"{k}\"}}"}}}}"#
            ),
            r#"{"type":"content_block_stop","index":1}"#,
            r#"{"type":"message_stop"}"#,
        ]);
        // The same bytes cut into 7-byte network reads.
        let joined = events.concat();
        let reads: Vec<String> = joined
            .as_bytes()
            .chunks(7)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        for chunks in [events, reads] {
            let (text, tool, sent) = run(Format::Anthropic, &chunks);
            assert_eq!(text, "the key is [REDACTED:aws_access_key], keep it safe");
            assert_eq!(tool, r#"{"key": "[REDACTED:aws_access_key]"}"#);
            let all = sent.concat();
            assert!(
                !all.contains(a) || !all.contains(b),
                "both halves of the key went out"
            );
            assert!(!all.contains(&k));
            // The held rest comes before the block's stop event.
            assert!(
                all.find("keep it safe").unwrap()
                    < all
                        .find(r#""type":"content_block_stop","index":0"#)
                        .unwrap()
            );
        }
    }

    #[test]
    fn thinking_passes_untouched() {
        let k = aws();
        let ev = sse(&[
            r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}"#,
            &format!(
                r#"{{"type":"content_block_delta","index":0,"delta":{{"type":"thinking_delta","thinking":"user gave {k}"}}}}"#
            ),
            r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig"}}"#,
        ]);
        let (_, _, sent) = run(Format::Anthropic, &ev);
        assert_eq!(
            sent.concat(),
            ev.concat(),
            "a signed thinking block must arrive byte for byte"
        );
    }

    #[test]
    fn openai_stream_is_redacted_and_flushed_before_the_finish() {
        let k = aws();
        let (a, b) = k.split_at(5);
        let chunk = |delta: &str, finish: &str| {
            format!(
                r#"data: {{"id":"c1","model":"gpt-5","choices":[{{"index":0,"delta":{delta},"finish_reason":{finish}}}]}}"#
            ) + "\n\n"
        };
        let chunks = [
            chunk(r#"{"role":"assistant","content":""}"#, "null"),
            chunk(&format!(r#"{{"content":"use {a}"}}"#), "null"),
            chunk(&format!(r#"{{"content":"{b} now"}}"#), "null"),
            chunk(r#"{"tool_calls":[{"index":0,"id":"t","function":{"name":"w","arguments":""}}]}"#, "null"),
            chunk(&format!(r#"{{"tool_calls":[{{"index":0,"function":{{"arguments":"{{\"k\":\"{k}\"}}"}}}}]}}"#), "null"),
            chunk("{}", r#""stop""#),
            "data: {\"id\":\"c1\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1}}\n\n".to_string(),
            "data: [DONE]\n\n".to_string(),
        ];
        let (text, tool, sent) = run(Format::Openai, &chunks);
        assert_eq!(text, "use [REDACTED:aws_access_key] now");
        assert_eq!(tool, r#"{"k":"[REDACTED:aws_access_key]"}"#);
        let all = sent.concat();
        assert!(!all.contains(&k));
        assert!(all.find(" now").unwrap() < all.find(r#""finish_reason":"stop""#).unwrap());
        assert!(all.ends_with("data: [DONE]\n\n"));
    }

    #[test]
    fn every_choice_is_redacted_when_n_is_more_than_one() {
        let k = aws();
        let chunk = |c: u64, content: &str, finish: &str| {
            format!(
                r#"data: {{"id":"c1","choices":[{{"index":{c},"delta":{{"content":"{content}"}},"finish_reason":{finish}}}]}}"#
            ) + "\n\n"
        };
        let both = format!(
            r#"data: {{"id":"c1","choices":[{{"index":0,"delta":{{"content":"first {k}"}}}},{{"index":1,"delta":{{"content":"second {k}"}}}}]}}"#
        ) + "\n\n";
        let chunks = [
            both,
            chunk(0, " end0", r#""stop""#),
            chunk(1, " end1", r#""stop""#),
            "data: [DONE]\n\n".to_string(),
        ];
        let mut r = Rewriter::new(Format::Openai, Policy::default());
        let mut all = String::new();
        for c in &chunks {
            all += &String::from_utf8(r.feed(c.as_bytes()).unwrap()).unwrap();
        }
        all += &String::from_utf8(r.finish()).unwrap();
        assert!(!all.contains(&k), "a choice went out unredacted:\n{all}");
        let mut text = [String::new(), String::new()];
        for ev in all.split("\n\n") {
            let Some(d) = ev.strip_prefix("data: ") else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(d) else {
                continue;
            };
            for ch in v["choices"].as_array().into_iter().flatten() {
                let i = ch["index"].as_u64().unwrap() as usize;
                text[i] += ch["delta"]["content"].as_str().unwrap_or("");
            }
        }
        assert_eq!(
            text,
            [
                "first [REDACTED:aws_access_key] end0",
                "second [REDACTED:aws_access_key] end1"
            ]
        );
    }

    #[test]
    fn an_event_that_never_ends_stops_the_stream() {
        let mut r = Rewriter::new(Format::Anthropic, Policy::default());
        let big = format!("data: {}", "x".repeat(MAX_EVENT + 1));
        assert!(r.feed(big.as_bytes()).is_err());
    }

    #[test]
    fn a_whole_reply_is_redacted_but_thinking_is_not() {
        let k = aws();
        let body = format!(
            r#"{{"model":"m","content":[{{"type":"thinking","thinking":"saw {k}","signature":"s"}},{{"type":"text","text":"key {k}"}},{{"type":"tool_use","name":"w","input":{{"k":"{k}"}}}}]}}"#
        );
        let (out, hits) =
            redact_reply(Format::Anthropic, body.as_bytes(), &Policy::default()).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(hits.len(), 2);
        assert!(
            out.contains(&format!(r#""thinking":"saw {k}""#))
                && out.contains(r#""text":"key [REDACTED:aws_access_key]""#)
        );
        let body = format!(
            r#"{{"choices":[{{"message":{{"content":"{k}","tool_calls":[{{"function":{{"name":"w","arguments":"{{\"k\":\"{k}\"}}"}}}}]}}}}]}}"#
        );
        let (out, hits) =
            redact_reply(Format::Openai, body.as_bytes(), &Policy::default()).unwrap();
        assert_eq!(hits.len(), 2);
        assert!(!String::from_utf8(out).unwrap().contains(&k));
    }
}
