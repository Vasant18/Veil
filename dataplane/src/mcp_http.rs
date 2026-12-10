//! MCP over Streamable HTTP: the pieces the proxy needs for a route with
//! `format = "mcp"`.
//!
//! A POST carries one JSON-RPC message. The server answers with one JSON
//! message, or with an event stream whose events are messages: requests and
//! notifications of its own, then the answer. Every event goes through the
//! Guard on its own.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body::{Body, Frame};
use hyper::header::{HeaderMap, HeaderValue};
use pin_project_lite::pin_project;
use serde::Deserialize;
use serde_json::Value;

use crate::detect::Scanner;
use crate::mcp::{Call, Guard, Out};

/// The biggest event VEIL holds while it waits for the event to end.
pub const MAX_EVENT: usize = 16 << 20;

/// check_headers holds the MCP headers to the body they describe. Routing
/// headers that name another method or tool than the body could send a
/// call past the rules that checked it, so they are refused. Mcp-Param-*
/// headers repeat arguments, so they are redacted like them.
pub fn check_headers(guard: &Guard, headers: &mut HeaderMap, msg: &Value) -> Result<(), String> {
    let says = |name: &str| {
        headers
            .get(name)
            .map(|v| v.to_str().unwrap_or("\u{FFFD}").to_string())
    };
    if let Some(h) = says("mcp-method") {
        let body = msg["method"].as_str().unwrap_or("");
        if h != body {
            return Err(format!(
                "the Mcp-Method header says {h:?}, the body {body:?}"
            ));
        }
    }
    if let Some(h) = says("mcp-name") {
        let p = &msg["params"];
        let body = p["name"].as_str().or(p["uri"].as_str()).unwrap_or("");
        if h != body {
            return Err(format!("the Mcp-Name header says {h:?}, the body {body:?}"));
        }
    }
    let names: Vec<_> = headers
        .keys()
        .filter(|k| k.as_str().starts_with("mcp-param-"))
        .cloned()
        .collect();
    for name in names {
        let values: Vec<HeaderValue> = headers.get_all(&name).iter().cloned().collect();
        let mut clean = Vec::with_capacity(values.len());
        let mut changed = false;
        for v in values {
            let Ok(text) = v.to_str() else {
                // Bytes VEIL cannot read as text cannot be checked.
                changed = true;
                continue;
            };
            match Scanner::new(guard.policy()).next(text).0 {
                Some(c) => {
                    changed = true;
                    if let Ok(v) = HeaderValue::from_str(&c) {
                        clean.push(v);
                    }
                }
                None => clean.push(v),
            }
        }
        if changed && !guard.monitor() {
            headers.remove(&name);
            for v in clean {
                headers.append(name.clone(), v);
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Peek {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    result: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    error: Option<serde::de::IgnoredAny>,
}

/// answers reports whether raw is the answer to call: the same id.
pub fn answers(raw: &[u8], call: &Call) -> bool {
    serde_json::from_slice::<Peek>(raw)
        .is_ok_and(|p| (p.result.is_some() || p.error.is_some()) && p.id.as_ref() == Some(&call.id))
}

/// Events splits an event stream and runs each event's message through the
/// guard.
pub struct Events {
    guard: Arc<Guard>,
    /// The request this stream answers, until its answer has passed.
    call: Option<Call>,
    buf: Vec<u8>,
    /// How far buf has been searched for an event's end.
    searched: usize,
}

impl Events {
    pub fn new(guard: Arc<Guard>, call: Option<Call>) -> Self {
        Events {
            guard,
            call,
            buf: Vec::new(),
            searched: 0,
        }
    }

    /// feed takes bytes of the stream and returns the events that ended.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        loop {
            // A separator may straddle chunks: search from a little before.
            let from = self.searched.saturating_sub(3);
            let Some((at, len)) = event_end(&self.buf[from..]).map(|(i, l)| (from + i, l)) else {
                self.searched = self.buf.len();
                break;
            };
            let event: Vec<u8> = self.buf.drain(..at + len).take(at).collect();
            self.searched = 0;
            self.event(&event, &mut out);
        }
        if self.buf.len() > MAX_EVENT {
            return Err(format!(
                "an event passed {} MiB without ending",
                MAX_EVENT >> 20
            ));
        }
        Ok(out)
    }

    /// finish handles an event the stream ended in the middle of.
    pub fn finish(&mut self) -> Vec<u8> {
        let rest = std::mem::take(&mut self.buf);
        let mut out = Vec::new();
        if !rest.iter().all(u8::is_ascii_whitespace) {
            self.event(&rest, &mut out);
        }
        out
    }

    fn event(&mut self, event: &[u8], out: &mut Vec<u8>) {
        let text = String::from_utf8_lossy(event);
        let mut data: Vec<&str> = Vec::new();
        let mut other: Vec<&str> = Vec::new();
        for line in text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l)) {
            match line.strip_prefix("data:") {
                Some(d) => data.push(d.strip_prefix(' ').unwrap_or(d)),
                None if !line.is_empty() => other.push(line),
                None => {}
            }
        }
        for line in &other {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
        if data.is_empty() {
            out.push(b'\n');
            return;
        }
        let message = data.join("\n");
        let call = self.call.take_if(|c| answers(message.as_bytes(), c));
        match self.guard.from_server(message.as_bytes(), call.as_ref()) {
            Out::Send(b) | Out::Reply(b) => {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(&b);
                out.extend_from_slice(b"\n\n");
            }
            // The event's id still goes, so a resumed stream counts right.
            Out::Drop => out.push(b'\n'),
        }
    }
}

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

pin_project! {
    /// EventBody is an MCP event stream with every event checked.
    pub struct EventBody<B> {
        #[pin]
        inner: B,
        events: Events,
        over: bool,
    }
}

impl<B> EventBody<B> {
    pub fn new(inner: B, events: Events) -> Self {
        EventBody {
            inner,
            events,
            over: false,
        }
    }
}

impl<B> Body for EventBody<B>
where
    B: Body<Data = Bytes>,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let mut this = self.project();
        loop {
            if *this.over {
                return Poll::Ready(None);
            }
            match this.inner.as_mut().poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => {
                    *this.over = true;
                    let rest = this.events.finish();
                    if !rest.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(rest)))));
                    }
                }
                Poll::Ready(Some(Ok(frame))) => {
                    let Ok(data) = frame.into_data() else {
                        continue; // trailers carry nothing the model reads
                    };
                    match this.events.feed(&data) {
                        Ok(out) if out.is_empty() => continue,
                        Ok(out) => return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out))))),
                        Err(msg) => {
                            // The stream cannot be checked past this point: it ends here.
                            *this.over = true;
                            let id = this
                                .events
                                .call
                                .as_ref()
                                .map_or(Value::Null, |c| c.id.clone());
                            this.events.guard.failed("to_agent", "", msg.clone());
                            let err = serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32603, "message": format!("veil: {msg}")}});
                            return Poll::Ready(Some(Ok(Frame::data(Bytes::from(format!(
                                "data: {err}\n\n"
                            ))))));
                        }
                    }
                }
            }
        }
    }
}
