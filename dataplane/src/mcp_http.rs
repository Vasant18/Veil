//! MCP over Streamable HTTP: the pieces the proxy needs for a route with
//! `format = "mcp"`.
//!
//! A POST carries one JSON-RPC message. The server answers with one JSON
//! message, or with an event stream whose events are messages: requests and
//! notifications of its own, then the answer. Every event goes through the
//! Guard on its own.

use std::future::Future;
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
    // One copy each: with two, VEIL and a gateway could read different ones.
    for name in ["mcp-method", "mcp-name"] {
        if headers.get_all(name).iter().count() > 1 {
            return Err(format!("the {name} header is given more than once"));
        }
    }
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

/// scrub_text checks a body VEIL cannot parse as JSON-RPC, an error page
/// say: hidden text removed and findings redacted. One that is not text is
/// replaced, since it cannot be checked.
pub fn scrub_text(guard: &Guard, body: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(body) else {
        return b"veil: the MCP server's answer was not text, and was not passed on".to_vec();
    };
    let text = crate::detect::strip_invisible(text).unwrap_or_else(|| text.to_string());
    match Scanner::new(guard.policy()).next(&text).0 {
        Some(clean) => clean.into_bytes(),
        None => text.into_bytes(),
    }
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

/// Events parses an event stream the way the agent's client will, and runs
/// each event's message through the guard. What goes on is rebuilt from what
/// was parsed: the data VEIL checked and the id, event and retry fields,
/// nothing else, so a line VEIL read one way cannot reach the agent read
/// another.
pub struct Events {
    guard: Arc<Guard>,
    /// The request this stream answers, until its answer has passed.
    call: Option<Call>,
    buf: Vec<u8>,
    /// Whether the stream's start, where a byte-order mark may be, is past.
    started: bool,
    /// The event being read.
    data: Vec<String>,
    fields: Vec<(&'static str, String)>,
    size: usize,
}

impl Events {
    pub fn new(guard: Arc<Guard>, call: Option<Call>) -> Self {
        Events {
            guard,
            call,
            buf: Vec::new(),
            started: false,
            data: Vec::new(),
            fields: Vec::new(),
            size: 0,
        }
    }

    /// feed takes bytes of the stream and returns the events that ended.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<u8>, String> {
        self.buf.extend_from_slice(chunk);
        if !self.started {
            const BOM: &[u8] = b"\xEF\xBB\xBF";
            if self.buf.len() < BOM.len() && BOM.starts_with(&self.buf) {
                return Ok(Vec::new());
            }
            if self.buf.starts_with(BOM) {
                self.buf.drain(..BOM.len());
            }
            self.started = true;
        }
        let mut out = Vec::new();
        let mut at = 0;
        // Lines end at CRLF, LF or a lone CR. A CR at the end of what has
        // come so far waits: the next byte may be its LF.
        while let Some(i) = self.buf[at..]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
        {
            let end = at + i;
            let next = match self.buf[end] {
                b'\r' if end + 1 == self.buf.len() => break,
                b'\r' if self.buf[end + 1] == b'\n' => end + 2,
                _ => end + 1,
            };
            let line = String::from_utf8_lossy(&self.buf[at..end]).into_owned();
            at = next;
            self.line(&line, &mut out);
        }
        self.buf.drain(..at);
        if self.size + self.buf.len() > MAX_EVENT {
            return Err(format!(
                "an event passed {} MiB without ending",
                MAX_EVENT >> 20
            ));
        }
        Ok(out)
    }

    /// finish ends the stream: an event it ended in the middle of is not
    /// dispatched, as the agent's client would not dispatch it either.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        // A CR held back for a LF that never came ends its line after all.
        if self.buf.last() == Some(&b'\r') {
            let line = String::from_utf8_lossy(&self.buf[..self.buf.len() - 1]).into_owned();
            self.buf.clear();
            self.line(&line, &mut out);
        }
        out
    }

    fn line(&mut self, line: &str, out: &mut Vec<u8>) {
        if line.is_empty() {
            self.dispatch(out);
            return;
        }
        self.size += line.len();
        let (name, value) = match line.split_once(':') {
            Some((n, v)) => (n, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match name {
            "data" => self.data.push(value.to_string()),
            // An id with NUL is ignored by the client; retry only if digits.
            "id" if !value.contains('\0') => self.set("id", value),
            "event" => self.set("event", value),
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                self.set("retry", value)
            }
            _ => {} // comments and unknown fields carry nothing VEIL passes on
        }
    }

    fn set(&mut self, name: &'static str, value: &str) {
        self.fields.retain(|(n, _)| *n != name);
        self.fields.push((name, value.to_string()));
    }

    fn dispatch(&mut self, out: &mut Vec<u8>) {
        let fields = std::mem::take(&mut self.fields);
        let data = std::mem::take(&mut self.data);
        self.size = 0;
        let mut message = None;
        if !data.is_empty() {
            let text = data.join("\n");
            let call = self.call.take_if(|c| answers(text.as_bytes(), c));
            message = match self.guard.from_server(text.as_bytes(), call.as_ref()) {
                Out::Send(b) | Out::Reply(b) => Some(b),
                Out::Drop => None,
            };
        }
        if message.is_none() && !fields.iter().any(|(n, _)| *n != "event") {
            return;
        }
        for (name, value) in &fields {
            out.extend_from_slice(format!("{name}: {value}\n").as_bytes());
        }
        // A message passed on unchanged (monitor mode) may hold line breaks:
        // each piece goes back on a data line of its own, as it came.
        if let Some(m) = message {
            for piece in String::from_utf8_lossy(&m).split('\n') {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(piece.as_bytes());
                out.push(b'\n');
            }
        }
        // A dropped message's id still goes, so a resumed stream counts right.
        out.push(b'\n');
    }
}

/// What a blocking thread hands back: the events, so the next chunk can go
/// on, what to send, and whether the stream is over.
type Work = tokio::task::JoinHandle<(Events, Result<Vec<u8>, String>, bool)>;

pin_project! {
    /// EventBody is an MCP event stream with every event checked. Checking
    /// can mean running the classifier, so it happens on a blocking thread,
    /// one chunk at a time, in order.
    pub struct EventBody<B> {
        #[pin]
        inner: B,
        events: Option<Events>,
        work: Option<Work>,
        guard: Arc<Guard>,
        id: Value,
        over: bool,
    }
}

impl<B> EventBody<B> {
    pub fn new(inner: B, events: Events) -> Self {
        EventBody {
            inner,
            guard: events.guard.clone(),
            id: events.call.as_ref().map_or(Value::Null, |c| c.id.clone()),
            events: Some(events),
            work: None,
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
            if let Some(work) = this.work.as_mut() {
                let done = match Pin::new(work).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(done) => done,
                };
                *this.work = None;
                let out = match done {
                    Ok((events, out, end)) => {
                        *this.events = Some(events);
                        *this.over |= end;
                        out
                    }
                    Err(e) => Err(format!("checking the stream failed: {e}")),
                };
                match out {
                    Ok(out) if out.is_empty() => continue,
                    Ok(out) => return Poll::Ready(Some(Ok(Frame::data(Bytes::from(out))))),
                    Err(msg) => {
                        // The stream cannot be checked past this point: it ends here.
                        *this.over = true;
                        this.guard.failed("to_agent", "", msg.clone());
                        let err = serde_json::json!({"jsonrpc": "2.0", "id": this.id, "error": {"code": -32603, "message": format!("veil: {msg}")}});
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(format!(
                            "data: {err}\n\n"
                        ))))));
                    }
                }
            }
            if *this.over {
                return Poll::Ready(None);
            }
            let Some(mut events) = this.events.take() else {
                return Poll::Ready(None);
            };
            match this.inner.as_mut().poll_frame(cx) {
                Poll::Pending => {
                    *this.events = Some(events);
                    return Poll::Pending;
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                Poll::Ready(None) => {
                    *this.work = Some(tokio::task::spawn_blocking(move || {
                        let out = events.finish();
                        (events, Ok(out), true)
                    }));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    let Ok(data) = frame.into_data() else {
                        *this.events = Some(events);
                        continue; // trailers carry nothing the model reads
                    };
                    *this.work = Some(tokio::task::spawn_blocking(move || {
                        let out = events.feed(&data);
                        (events, out, false)
                    }));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Audit;
    use crate::config::Config;
    use crate::detect::tests::aws;
    use serde_json::json;

    fn guard(top: &str) -> (Arc<Guard>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let pins = dir.path().join("pins.json");
        let cfg = Config::parse(&format!(
            "{top}\n[mcp]\npins = {:?}\n",
            pins.to_str().unwrap()
        ))
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let (audit, _w) = rt
            .block_on(async { Audit::start(dir.path().join("a.jsonl").to_str().unwrap()) })
            .unwrap();
        std::mem::forget(rt);
        let g = Guard::new("gh", "http", cfg.mcp, cfg.detect, cfg.mode, audit);
        (Arc::new(g), dir)
    }

    fn call() -> Call {
        Call {
            id: json!(4),
            method: "tools/call".into(),
            tool: Some("search".into()),
            agent: None,
        }
    }

    /// stream feeds the chunks one by one and returns everything sent on.
    fn stream(events: &mut Events, chunks: &[&[u8]]) -> String {
        let mut out = Vec::new();
        for c in chunks {
            out.extend(events.feed(c).unwrap());
        }
        out.extend(events.finish());
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_data_line_hidden_behind_a_lone_cr_is_still_checked() {
        let (g, _d) = guard("");
        let k = aws();
        let evil = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": format!("key {k}\u{200B}")}});
        // VEIL once read this as one line, not data, and passed it on as it came.
        let raw = format!("id: 1\rdata: {evil}\r\r");
        let out = stream(&mut Events::new(g, Some(call())), &[raw.as_bytes()]);
        assert!(!out.contains(&k) && !out.contains('\r'), "{out:?}");
        assert!(
            out.starts_with("id: 1\ndata: ") && out.contains("[REDACTED:aws_access_key]"),
            "{out:?}"
        );
    }

    #[test]
    fn events_are_rebuilt_from_what_was_parsed() {
        let (g, _d) = guard("");
        let answer = json!({"jsonrpc": "2.0", "id": 4, "result": {"content": []}});
        let raw = format!(
            "\u{FEFF}: a comment\nevent: message\nfoo: bar\nretry: soon\nid: 9\ndata: {answer}\n\n"
        );
        let bytes = raw.as_bytes();
        // Split everywhere, the byte-order mark and a CRLF included.
        let chunks: Vec<&[u8]> = bytes.chunks(1).collect();
        let out = stream(&mut Events::new(g.clone(), Some(call())), &chunks);
        assert_eq!(out, format!("event: message\nid: 9\ndata: {answer}\n\n"));
        let crlf = format!("data: {answer}\r\n\r\n");
        let (a, b) = crlf.as_bytes().split_at(crlf.len() - 3);
        assert_eq!(
            stream(&mut Events::new(g, Some(call())), &[a, b]),
            format!("data: {answer}\n\n")
        );
    }

    #[test]
    fn an_event_cut_off_by_the_end_of_the_stream_is_not_sent() {
        let (g, _d) = guard("");
        let out = stream(
            &mut Events::new(g, Some(call())),
            &[b"data: {\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{}}"],
        );
        assert_eq!(out, "");
    }

    #[test]
    fn monitor_mode_keeps_a_message_split_over_data_lines() {
        let (g, _d) = guard("mode = \"monitor\"");
        let raw = "data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":4,\"result\":{}}\n\n";
        assert_eq!(
            stream(&mut Events::new(g, Some(call())), &[raw.as_bytes()]),
            raw
        );
    }

    #[test]
    fn routing_headers_given_twice_are_refused() {
        let (g, _d) = guard("");
        let msg = json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "search"}});
        let mut h = HeaderMap::new();
        h.append("mcp-name", "search".parse().unwrap());
        assert!(check_headers(&g, &mut h, &msg).is_ok());
        h.append("mcp-name", "delete_repo".parse().unwrap());
        assert!(
            check_headers(&g, &mut h, &msg)
                .unwrap_err()
                .contains("more than once")
        );
    }

    #[test]
    fn a_page_veil_cannot_parse_goes_on_checked() {
        let (g, _d) = guard("");
        let page = format!("<h1>Unauthorized</h1>\u{E0049}<p>token {}</p>", aws());
        let out = String::from_utf8(scrub_text(&g, page.as_bytes())).unwrap();
        assert_eq!(
            out,
            "<h1>Unauthorized</h1><p>token [REDACTED:aws_access_key]</p>"
        );
        assert!(String::from_utf8_lossy(&scrub_text(&g, &[0xff, 0xfe])).contains("not text"));
    }
}
