//! Answers: what a model sends back, watched on the way through.
//!
//! The answer is not held back: every frame goes to the agent the moment it
//! arrives. A copy is decoded on the side (server-sent events for a stream,
//! the JSON for a plain reply) into a summary: the model, tokens used, why
//! it stopped, which tools it called, and any secrets in what it wrote.
//! Changing the answer as it streams is `rewrite`'s job; this module only reads it.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;
use serde::Serialize;
use serde_json::Value;

use crate::detect::{self, Policy};
use crate::inspect::{Format, Found, Part, Tally};

/// How much answer text is kept for scanning. Past it the answer still
/// streams through in full; the summary says it was cut.
pub const MAX_TEXT: usize = 1 << 20;
/// A plain JSON answer is decoded only up to this size.
pub const MAX_JSON: usize = 16 << 20;
/// One server-sent event line longer than this stops the decoding.
const MAX_LINE: usize = 4 << 20;

/// Usage is the token count the provider reported.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub cache_read: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub cache_write: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

/// Summary is what VEIL saw in one answer.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    pub usage: Usage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<Found>,
    /// Findings redacted out of the answer before the agent saw it
    /// (enforce mode). The findings above are what the model wrote.
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub redacted: usize,
    pub bytes: u64,
    /// The answer arrived in full, as far as VEIL could tell.
    pub complete: bool,
    /// Text past MAX_TEXT, or JSON past MAX_JSON, was not looked at.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cut: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip)]
    /// What the model wrote, per choice (OpenAI's n > 1), for scanning.
    pub(crate) text: std::collections::BTreeMap<u64, String>,
}

impl Summary {
    pub(crate) fn scrub(&mut self, clean: impl Fn(&mut String)) {
        self.model.as_mut().map(&clean);
        self.stop_reason.as_mut().map(&clean);
        self.error.as_mut().map(&clean);
        self.tool_calls.iter_mut().for_each(&clean);
    }

    fn text(&mut self, s: &str) {
        self.text_for(0, s);
    }

    /// text_for keeps what choice wrote, up to MAX_TEXT over all choices.
    fn text_for(&mut self, choice: u64, s: &str) {
        let used: usize = self.text.values().map(String::len).sum();
        let room = MAX_TEXT.saturating_sub(used);
        let mut end = s.len().min(room);
        if end < s.len() {
            self.cut = true;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
        }
        self.text.entry(choice).or_default().push_str(&s[..end]);
    }

    fn finish(&mut self, policy: &Policy) {
        let mut tally = Tally::default();
        for text in self.text.values() {
            tally.add(Part::Assistant, &detect::find(text, policy));
        }
        self.findings = tally.done(policy);
    }
}

/// How the copy of the answer is decoded.
enum Decoder {
    Events {
        format: Option<Format>,
        line: Vec<u8>,
        data: String,
        broken: bool,
    },
    Json {
        format: Option<Format>,
        buf: Vec<u8>,
    },
    Nothing,
}

/// Watcher decodes an answer fed to it piece by piece.
pub struct Watcher {
    decoder: Decoder,
    summary: Summary,
    policy: Policy,
}

impl Watcher {
    /// new picks the decoder from the answer's Content-Type. Answers in an
    /// unknown format, or of another type, are only counted.
    pub fn new(format: Option<Format>, content_type: Option<&str>, policy: Policy) -> Self {
        let ct = content_type.unwrap_or("");
        // An answer in no known format is still read for its usage, so it
        // counts against token budgets.
        let decoder = if ct.starts_with("text/event-stream") {
            Decoder::Events {
                format,
                line: Vec::new(),
                data: String::new(),
                broken: false,
            }
        } else if ct.contains("json") {
            Decoder::Json {
                format,
                buf: Vec::new(),
            }
        } else {
            Decoder::Nothing
        };
        Watcher {
            decoder,
            summary: Summary::default(),
            policy,
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        self.summary.bytes += chunk.len() as u64;
        match &mut self.decoder {
            Decoder::Events {
                format,
                line,
                data,
                broken,
            } => {
                if *broken {
                    return;
                }
                for &b in chunk {
                    if b != b'\n' {
                        line.push(b);
                        if line.len() > MAX_LINE {
                            *broken = true;
                            self.summary.cut = true;
                            return;
                        }
                        continue;
                    }
                    let l = String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line))
                        .into_owned();
                    line.clear();
                    if l.is_empty() {
                        if !data.is_empty() {
                            event(*format, data, &mut self.summary);
                            data.clear();
                        }
                    } else if let Some(d) = l.strip_prefix("data:") {
                        // One event can be many data lines: cap the event too.
                        if data.len() + d.len() + 1 > MAX_LINE {
                            *broken = true;
                            self.summary.cut = true;
                            return;
                        }
                        if !data.is_empty() {
                            data.push('\n');
                        }
                        data.push_str(d.strip_prefix(' ').unwrap_or(d));
                    }
                }
            }
            Decoder::Json { buf, .. } => {
                if buf.len() + chunk.len() > MAX_JSON {
                    self.summary.cut = true;
                    self.decoder = Decoder::Nothing;
                } else {
                    buf.extend_from_slice(chunk);
                }
            }
            Decoder::Nothing => {}
        }
    }

    /// end finishes the summary. complete says whether the body ended
    /// normally rather than being cut off.
    pub fn end(mut self, complete: bool, error: Option<String>) -> Summary {
        match std::mem::replace(&mut self.decoder, Decoder::Nothing) {
            Decoder::Events { format, data, .. } => {
                if !data.is_empty() {
                    event(format, &data, &mut self.summary);
                }
                // A stream that never said it was done did not finish.
                self.summary.complete = complete && self.summary.stop_reason.is_some();
            }
            Decoder::Json { format, buf } => {
                match serde_json::from_slice::<Value>(&buf) {
                    Ok(v) => reply(format, &v, &mut self.summary),
                    Err(e) if complete => {
                        self.summary.error = Some(format!("the answer is not valid JSON: {e}"))
                    }
                    Err(_) => {}
                }
                self.summary.complete = complete;
            }
            Decoder::Nothing => self.summary.complete = complete,
        }
        if error.is_some() {
            self.summary.error = error;
        }
        self.summary.finish(&self.policy);
        self.summary
    }
}

fn u(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn s(v: &Value, key: &str) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string)
}

/// event decodes one server-sent event.
fn event(format: Option<Format>, data: &str, sum: &mut Summary) {
    if data == "[DONE]" {
        return;
    }
    let Ok(v) = serde_json::from_str::<Value>(data) else {
        return;
    };
    let Some(format) = format else {
        any_usage(&v, sum);
        return;
    };
    match format {
        Format::Anthropic => match v.get("type").and_then(Value::as_str) {
            Some("message_start") => {
                let m = &v["message"];
                sum.model = s(m, "model");
                anthropic_usage(&m["usage"], sum);
            }
            Some("content_block_start") => {
                let b = &v["content_block"];
                if b["type"] == "tool_use" || b["type"] == "server_tool_use" {
                    sum.tool_calls.push(s(b, "name").unwrap_or_default());
                }
            }
            Some("content_block_delta") => {
                let d = &v["delta"];
                for key in ["text", "partial_json"] {
                    if let Some(t) = d.get(key).and_then(Value::as_str) {
                        sum.text(t);
                    }
                }
            }
            Some("message_delta") => {
                if let Some(r) = s(&v["delta"], "stop_reason") {
                    sum.stop_reason = Some(r);
                }
                anthropic_usage(&v["usage"], sum);
            }
            Some("error") => {
                sum.error = s(&v["error"], "message").or(Some("the API sent an error event".into()))
            }
            _ => {}
        },
        Format::Openai => {
            if let Some(m) = s(&v, "model") {
                sum.model = Some(m);
            }
            for (pos, c) in v["choices"].as_array().into_iter().flatten().enumerate() {
                let choice = c["index"].as_u64().unwrap_or(pos as u64);
                let d = &c["delta"];
                if let Some(t) = d.get("content").and_then(Value::as_str) {
                    sum.text_for(choice, t);
                }
                for call in d["tool_calls"].as_array().into_iter().flatten() {
                    if let Some(name) = call["function"].get("name").and_then(Value::as_str) {
                        sum.tool_calls.push(name.to_string());
                    }
                    if let Some(args) = call["function"].get("arguments").and_then(Value::as_str) {
                        sum.text_for(choice, args);
                    }
                }
                if let Some(r) = s(c, "finish_reason") {
                    sum.stop_reason = Some(r);
                }
            }
            if v["usage"].is_object() {
                openai_usage(&v["usage"], sum);
            }
            if let Some(e) = v.get("error") {
                sum.error = s(e, "message").or(Some(e.to_string()));
            }
        }
    }
}

/// reply decodes a whole, non-streamed answer.
fn reply(format: Option<Format>, v: &Value, sum: &mut Summary) {
    sum.model = s(v, "model");
    let Some(format) = format else {
        any_usage(v, sum);
        return;
    };
    match format {
        Format::Anthropic => {
            sum.stop_reason = s(v, "stop_reason");
            anthropic_usage(&v["usage"], sum);
            for b in v["content"].as_array().into_iter().flatten() {
                match b["type"].as_str() {
                    Some("text") => sum.text(b["text"].as_str().unwrap_or("")),
                    Some("tool_use" | "server_tool_use") => {
                        sum.tool_calls.push(s(b, "name").unwrap_or_default());
                        sum.text(&b["input"].to_string());
                    }
                    _ => {}
                }
            }
        }
        Format::Openai => {
            openai_usage(&v["usage"], sum);
            for (pos, c) in v["choices"].as_array().into_iter().flatten().enumerate() {
                let choice = c["index"].as_u64().unwrap_or(pos as u64);
                if let Some(r) = s(c, "finish_reason") {
                    sum.stop_reason = Some(r);
                }
                let m = &c["message"];
                sum.text_for(choice, m["content"].as_str().unwrap_or(""));
                for call in m["tool_calls"].as_array().into_iter().flatten() {
                    sum.tool_calls
                        .push(s(&call["function"], "name").unwrap_or_default());
                    sum.text_for(choice, call["function"]["arguments"].as_str().unwrap_or(""));
                }
            }
        }
    }
    if let Some(e) = v.get("error") {
        sum.error = s(e, "message").or(Some(e.to_string()));
    }
}

/// any_usage reads a usage object in either naming, wherever an API in no
/// known format tends to put it.
fn any_usage(v: &Value, sum: &mut Summary) {
    for u in [&v["usage"], &v["message"]["usage"], &v["response"]["usage"]] {
        if u.get("prompt_tokens").is_some() {
            openai_usage(u, sum);
        } else if u.is_object() {
            anthropic_usage(u, sum);
        }
    }
}

fn anthropic_usage(u_: &Value, sum: &mut Summary) {
    if !u_.is_object() {
        return;
    }
    // message_start carries the input side, message_delta the running output.
    for (key, slot) in [
        ("input_tokens", &mut sum.usage.input),
        ("output_tokens", &mut sum.usage.output),
        ("cache_read_input_tokens", &mut sum.usage.cache_read),
        ("cache_creation_input_tokens", &mut sum.usage.cache_write),
    ] {
        if u_.get(key).is_some() {
            *slot = u(u_, key);
        }
    }
}

fn openai_usage(u_: &Value, sum: &mut Summary) {
    let cached = u(&u_["prompt_tokens_details"], "cached_tokens");
    sum.usage.input = u(u_, "prompt_tokens").saturating_sub(cached);
    sum.usage.cache_read = cached;
    sum.usage.output = u(u_, "completion_tokens");
}

pin_project! {
    /// Watched passes a body through unchanged, feeding a copy to a
    /// Watcher, and hands the summary to done when the body ends, fails or
    /// is dropped because the agent went away.
    pub struct Watched<B, F: FnOnce(Summary)> {
        #[pin]
        inner: B,
        watcher: Option<Watcher>,
        done: Option<F>,
    }

    impl<B, F: FnOnce(Summary)> PinnedDrop for Watched<B, F> {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            if let (Some(w), Some(done)) = (this.watcher.take(), this.done.take()) {
                done(w.end(false, Some("the agent closed the connection before the answer ended".into())));
            }
        }
    }
}

impl<B, F: FnOnce(Summary)> Watched<B, F> {
    pub fn new(inner: B, watcher: Watcher, done: F) -> Self {
        Watched {
            inner,
            watcher: Some(watcher),
            done: Some(done),
        }
    }
}

impl<B, F> Body for Watched<B, F>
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
        let polled = this.inner.as_mut().poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let (Some(data), Some(w)) = (frame.data_ref(), this.watcher.as_mut()) {
                    w.feed(data);
                }
                // A body with a known length is not polled again after its last
                // frame, so the end has to be noticed here.
                if this.inner.is_end_stream()
                    && let (Some(w), Some(done)) = (this.watcher.take(), this.done.take())
                {
                    done(w.end(true, None));
                }
            }
            Poll::Ready(Some(Err(e))) => {
                if let (Some(w), Some(done)) = (this.watcher.take(), this.done.take()) {
                    done(w.end(false, Some(format!("the answer broke off: {e}"))));
                }
            }
            Poll::Ready(None) => {
                if let (Some(w), Some(done)) = (this.watcher.take(), this.done.take()) {
                    done(w.end(true, None));
                }
            }
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_of_known_length_is_complete_without_a_final_poll() {
        use http_body_util::Full;
        use std::sync::{Arc, Mutex};
        use std::task::Waker;

        let body = r#"{"model":"m","stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":2}}"#;
        let got: Arc<Mutex<Option<Summary>>> = Arc::default();
        let sink = got.clone();
        let watcher = Watcher::new(Some(Format::Anthropic), Some("application/json"), Policy::default());
        let mut watched = Box::pin(Watched::new(
            Full::new(Bytes::from(body)),
            watcher,
            move |s| *sink.lock().unwrap() = Some(s),
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(watched.as_mut().poll_frame(&mut cx), Poll::Ready(Some(Ok(_)))));
        // hyper stops here for a Content-Length body: the body is dropped, not polled again.
        drop(watched);
        let s = got.lock().unwrap().take().expect("a summary");
        assert!(s.complete, "an answer read to its end is complete: {:?}", s.error);
    }

    fn watch(format: Format, ct: &str, chunks: &[&str]) -> Summary {
        let mut w = Watcher::new(Some(format), Some(ct), Policy::default());
        for c in chunks {
            w.feed(c.as_bytes());
        }
        w.end(true, None)
    }

    #[test]
    fn anthropic_stream() {
        let key = crate::detect::tests::aws();
        let events = [
            "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5\",\"usage\":{\"input_tokens\":12,\"cache_read_input_tokens\":100,\"output_tokens\":1}}}\n\n",
            "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"the key is AKIA",
            // An event split across two network reads.
            &format!("{}\"}}}}\n\n", &key[4..]),
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"t\",\"name\":\"deploy\",\"input\":{}}}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":40}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        ];
        let s = watch(Format::Anthropic, "text/event-stream", &events);
        assert_eq!(s.model.as_deref(), Some("claude-opus-5"));
        assert_eq!(
            s.usage,
            Usage {
                input: 12,
                output: 40,
                cache_read: 100,
                cache_write: 0
            }
        );
        assert_eq!(
            (
                s.stop_reason.as_deref(),
                s.tool_calls.as_slice(),
                s.complete
            ),
            (Some("tool_use"), &["deploy".to_string()][..], true)
        );
        assert_eq!(
            s.findings,
            [Found {
                kind: "aws_access_key",
                category: detect::Category::Secret,
                part: Part::Assistant,
                count: 1,
                act: detect::Act::Redact,
            }]
        );
    }

    #[test]
    fn openai_stream_and_replies() {
        let s = watch(
            Format::Openai,
            "text/event-stream; charset=utf-8",
            &[
                "data: {\"model\":\"gpt-5\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\r\n\r\n",
                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"ls\",\"arguments\":\"{}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n",
                "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":50,\"completion_tokens\":7,\"prompt_tokens_details\":{\"cached_tokens\":30}}}\n\n",
                "data: [DONE]\n\n",
            ],
        );
        assert_eq!(
            (s.model.as_deref(), s.stop_reason.as_deref()),
            (Some("gpt-5"), Some("tool_calls"))
        );
        assert_eq!(
            (
                s.usage.input,
                s.usage.cache_read,
                s.usage.output,
                s.tool_calls.len()
            ),
            (20, 30, 7, 1)
        );

        let s = watch(
            Format::Anthropic,
            "application/json",
            &[
                r#"{"model":"claude-opus-5","stop_reason":"end_turn","content":[{"type":"text","text":"done"}],"usage":{"input_tokens":5,"output_tokens":2}}"#,
            ],
        );
        assert_eq!(
            (s.stop_reason.as_deref(), s.usage.output, s.complete),
            (Some("end_turn"), 2, true)
        );
        let s = watch(
            Format::Openai,
            "application/json",
            &[
                r#"{"model":"gpt-5","choices":[{"finish_reason":"stop","message":{"content":"x"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}"#,
            ],
        );
        assert_eq!((s.stop_reason.as_deref(), s.usage.input), (Some("stop"), 3));
    }

    #[test]
    fn unfinished_and_oversized_answers_say_so() {
        let s = watch(
            Format::Anthropic,
            "text/event-stream",
            &["data: {\"type\":\"message_start\",\"message\":{}}\n\n"],
        );
        assert!(!s.complete, "a stream with no stop reason is not complete");
        let mut w = Watcher::new(
            Some(Format::Anthropic),
            Some("text/event-stream"),
            Policy::default(),
        );
        w.feed(&vec![b'x'; MAX_LINE + 1]);
        let s = w.end(true, None);
        assert!(s.cut && !s.complete);
        // Many short data lines in one event are capped as one event.
        let mut w = Watcher::new(
            Some(Format::Anthropic),
            Some("text/event-stream"),
            Policy::default(),
        );
        let line = format!("data: {}\n", "x".repeat(1000));
        for _ in 0..(MAX_LINE / 1000 + 10) {
            w.feed(line.as_bytes());
        }
        assert!(w.end(true, None).cut);
        let s = watch(Format::Openai, "text/plain", &["whatever"]);
        assert_eq!((s.bytes, s.complete), (8, true));
    }
}
