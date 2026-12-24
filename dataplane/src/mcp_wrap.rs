//! `veil mcp wrap`: VEIL between an agent and a stdio MCP server.
//!
//! The agent starts `veil mcp wrap --name fs -- npx some-server` in place of
//! the server. VEIL starts the server, and every line in either direction
//! goes through the Guard. The server's stderr is passed through untouched:
//! it is the server's log, and nothing there reaches the model.

use std::collections::HashMap;
use std::io;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

use crate::mcp::{Call, Guard, Out};

/// The longest line VEIL reads. A tool result can be a whole file.
pub const MAX_LINE: usize = 64 << 20;
/// Requests the agent may have waiting for an answer.
const MAX_PENDING: usize = 4096;
/// How long a server has to exit once the agent is gone.
const GRACE: Duration = Duration::from_secs(5);

enum Read {
    Line,
    TooLong,
    Eof,
}

/// read_line reads up to a newline into buf, without it. A line longer than
/// max is read to its end and discarded.
async fn read_line<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<Read> {
    buf.clear();
    let mut too_long = false;
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(if too_long {
                Read::TooLong
            } else if buf.is_empty() {
                Read::Eof
            } else {
                Read::Line
            });
        }
        let (part, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (&chunk[..i], Some(i + 1)),
            None => (chunk, None),
        };
        if !too_long && buf.len() + part.len() <= max {
            buf.extend_from_slice(part);
        } else {
            too_long = true;
            buf.clear();
        }
        let used = done.unwrap_or(chunk.len());
        r.consume(used);
        if done.is_some() {
            return Ok(if too_long { Read::TooLong } else { Read::Line });
        }
    }
}

#[derive(Deserialize)]
struct Peek {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    params: Option<Value>,
    #[serde(default)]
    result: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    error: Option<serde::de::IgnoredAny>,
}

fn key(id: &Value) -> String {
    id.to_string()
}

fn rpc_error(id: &Value, message: &str) -> Vec<u8> {
    serde_json::json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32600, "message": message}})
        .to_string()
        .into_bytes()
}

/// Current is the guard in force, which a new policy replaces. Each message
/// is checked by the guard in force when it arrives.
pub type Current = Arc<std::sync::RwLock<Arc<Guard>>>;

fn current(c: &Current) -> Arc<Guard> {
    c.read().unwrap().clone()
}

/// wrap runs command as a stdio MCP server, with the agent on agent_in and
/// agent_out, until one side is done. It returns the server's exit status.
/// The variables named in hide are not passed to the server.
pub async fn wrap<R, W>(
    guard: Current,
    agent_in: R,
    agent_out: W,
    command: &[String],
    hide: &[String],
) -> io::Result<ExitStatus>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (program, args) = command
        .split_first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no server command to run"))?;
    let mut cmd = Command::new(program);
    for name in hide {
        cmd.env_remove(name);
    }
    let mut child = cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("start {program}: {e}")))?;
    let mut server_in = child.stdin.take().expect("piped stdin");
    let server_out = child.stdout.take().expect("piped stdout");

    let pending: Arc<Mutex<HashMap<String, Call>>> = Arc::default();

    // One writer to the agent: answers from the server and VEIL's own
    // refusals both go to it, a whole line at a time.
    let (to_agent, mut lines) = mpsc::channel::<Vec<u8>>(64);
    let writer = tokio::spawn(async move {
        let mut out = agent_out;
        while let Some(mut line) = lines.recv().await {
            line.push(b'\n');
            if out.write_all(&line).await.is_err() || out.flush().await.is_err() {
                break;
            }
        }
    });

    let agent_side = {
        let (guard, pending, to_agent) = (guard.clone(), pending.clone(), to_agent.clone());
        tokio::spawn(async move {
            let mut r = BufReader::new(agent_in);
            let mut buf = Vec::new();
            loop {
                match read_line(&mut r, &mut buf, MAX_LINE).await {
                    Ok(Read::Line) => {}
                    Ok(Read::TooLong) => {
                        let msg = format!(
                            "veil: a message longer than {MAX_LINE} bytes was not passed on"
                        );
                        let _ = to_agent.send(rpc_error(&Value::Null, &msg)).await;
                        continue;
                    }
                    Ok(Read::Eof) | Err(_) => break,
                }
                if buf.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let peek: Option<Peek> = serde_json::from_slice(&buf).ok();
                if let Some(p) = &peek
                    && p.method.as_deref() == Some("notifications/cancelled")
                    && let Some(id) = p.params.as_ref().and_then(|x| x.get("requestId"))
                {
                    pending.lock().unwrap().remove(&key(id));
                }
                let (g, raw) = (current(&guard), buf.clone());
                let Ok((out, call)) = tokio::task::spawn_blocking(move || g.from_agent(&raw)).await
                else {
                    break;
                };
                match out {
                    Out::Send(bytes) => {
                        if let Some(c) = call {
                            let full = {
                                let mut p = pending.lock().unwrap();
                                let full = p.len() >= MAX_PENDING && !p.contains_key(&key(&c.id));
                                if !full {
                                    p.insert(key(&c.id), c.clone());
                                }
                                full
                            };
                            if full {
                                let msg = "veil: too many requests waiting for an answer";
                                let _ = to_agent.send(rpc_error(&c.id, msg)).await;
                                continue;
                            }
                        }
                        let mut line = bytes;
                        line.push(b'\n');
                        if server_in.write_all(&line).await.is_err()
                            || server_in.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    Out::Reply(bytes) => {
                        let _ = to_agent.send(bytes).await;
                    }
                    Out::Drop => {}
                }
            }
            // The agent is gone: closing the server's stdin asks it to exit.
            drop(server_in);
        })
    };

    let server_side = {
        let to_agent = to_agent.clone();
        tokio::spawn(async move {
            let mut r = BufReader::new(server_out);
            let mut buf = Vec::new();
            loop {
                match read_line(&mut r, &mut buf, MAX_LINE).await {
                    Ok(Read::Line) => {}
                    Ok(Read::TooLong) => {
                        eprintln!(
                            "veil mcp: dropped a server message longer than {MAX_LINE} bytes"
                        );
                        continue;
                    }
                    Ok(Read::Eof) | Err(_) => break,
                }
                if buf.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let call = match serde_json::from_slice::<Peek>(&buf) {
                    Ok(p) if p.result.is_some() || p.error.is_some() => {
                        p.id.as_ref()
                            .and_then(|id| pending.lock().unwrap().remove(&key(id)))
                    }
                    _ => None,
                };
                let (g, raw) = (current(&guard), buf.clone());
                let Ok(out) =
                    tokio::task::spawn_blocking(move || g.from_server(&raw, call.as_ref())).await
                else {
                    break;
                };
                if let Out::Send(bytes) | Out::Reply(bytes) = out
                    && to_agent.send(bytes).await.is_err()
                {
                    break;
                }
            }
        })
    };
    drop(to_agent);

    let mut server_side = server_side;
    let mut agent_side = agent_side;
    tokio::select! {
        _ = &mut server_side => {}
        _ = async { let _ = (&mut agent_side).await; tokio::time::sleep(GRACE).await } => {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(GRACE, &mut server_side).await;
        }
    }
    agent_side.abort();
    let status = child.wait().await?;
    let _ = tokio::time::timeout(GRACE, writer).await;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn long_lines_are_cut_off_whole() {
        let input: &[u8] = b"short\nthis one is too long\nok\nlast";
        let mut r = BufReader::with_capacity(4, input);
        let mut buf = Vec::new();
        let mut got = Vec::new();
        loop {
            match read_line(&mut r, &mut buf, 8).await.unwrap() {
                Read::Line => got.push(String::from_utf8(buf.clone()).unwrap()),
                Read::TooLong => got.push("<too long>".into()),
                Read::Eof => break,
            }
        }
        assert_eq!(got, ["short", "<too long>", "ok", "last"]);
    }
}
