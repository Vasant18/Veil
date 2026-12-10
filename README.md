# VEIL Shield

An AI firewall: a security proxy that sits inline between AI agents and
what they talk to, model APIs and MCP tool servers, and looks at everything
that passes. It is a web application firewall for agent traffic.

An agent today sends its prompts, your files and its tool results to a
model API, and runs tools that third-party MCP servers describe to it.
Nothing in that path checks whether a secret is about to leave, whether a
tool result is an injected instruction, or whether a tool's description
changed since you approved it. VEIL is that check.

## Architecture

```
agent (WAYNE, Claude Code, Cursor...)
   │  base URL / MCP config point at VEIL
   ▼
┌──────────── data plane (Rust) ────────────┐       ┌──── control plane (Go) ────┐
│ LLM proxy: Anthropic and OpenAI formats,   │◀─gRPC─│ policies, versioned        │
│   streamed answers inspected as they go    │config │ pushed to data planes      │
│ MCP proxy: stdio wrapper and HTTP          │       │ audit ingest and search    │
│ detectors → policy (CEL) → allow, redact,  │──────▶│ CLI, policy dry-run against│
│   block or log                             │events │ recorded traffic           │
└───────────────────────────────────────────┘       └────────────────────────────┘
   ▼
model APIs (Claude, OpenAI, Ollama)            MCP servers
```

**The data plane is Rust.** It parses hostile input all day (prompts, tool
results, MCP JSON), so memory safety without a garbage collector is the
right default, and inspecting a streamed answer without stalling it should
not depend on GC pauses. tokio, hyper and rustls carry the traffic.

**The control plane is Go.** Policies, storage, an API and a CLI are what
Go is good at, and the agent side of every protocol involved (Messages,
Chat Completions, MCP) already exists in Go in
[WAYNE](https://github.com/Vasant18/wayne).

**Policies are CEL.** The same expression language has a Go and a Rust
implementation, so the control plane can check and dry-run a policy and the
data plane evaluates exactly the same rule.

## Layout

| Path | What it is |
|---|---|
| [`learn/`](learn) | The whole idea in one file: a proxy that redacts secrets from requests before they reach the model API, and streams the answer back. Read it first. |

## What can go wrong, and what VEIL does

| Failure | Behaviour | Test |
|---|---|---|
| A prompt carries an AWS key, GitHub token, model API key or private key | Replaced with `[REDACTED:kind]` before the request leaves; the log names the kinds, never the values | `secrets_are_redacted_before_they_leave`, `redacts_each_kind_and_counts_them` |
| A secret is split across two network reads | The whole body is read before anything is scanned or sent | `secrets_are_redacted_before_they_leave` |
| A key hides behind a JSON escape (`\u0041KIA…`), or sits on its own line, right after the two characters `\n` | JSON bodies are scanned string by string after decoding, keys included, never as raw bytes | `json_escapes_and_line_breaks_do_not_hide_a_key` |
| A private key | The whole PEM block is redacted, up to its END line, or to the end of the string if it has none, not just the BEGIN line | `the_whole_private_key_is_redacted` |
| A key split across strings, as when a file is read in two parts | Once a string opens a key block without closing it, the strings after it are redacted up to the END line | `a_key_split_across_strings_is_redacted_to_its_end` |
| A duplicate JSON key: VEIL's parser keeps one value, the API's might read the other | The tree VEIL scanned is what goes upstream, re-encoded with key order and exact numbers kept; the original bytes never do | `what_goes_upstream_is_what_was_scanned` |
| A body that looks like JSON but does not parse | Refused with 400: as raw text it could hide an escaped key, and a lenient upstream might still read it | `json_that_does_not_parse_is_refused`, `what_cannot_be_checked_is_not_sent` |
| A body that is not text, or is over 10 MiB | Refused (400, 413), never forwarded: what cannot be checked is not sent | `what_cannot_be_checked_is_not_sent` |
| A streamed model answer | Passed through frame by frame, so the agent sees it as it is written | `the_answer_streams_through` |
| Hop-by-hop headers, including ones named in `Connection` | Dropped in both directions; `Via: 1.1 veil` added | `secrets_are_redacted_before_they_leave` |
| A client sends its headers a byte at a time | Dropped after 10 seconds | (hyper's header timeout) |
| The model API is down | 502 with the reason | `a_dead_upstream_is_a_502` |
| A proxy holding API keys reachable from the network | Listens on 127.0.0.1 unless told otherwise | (default) |

**Known gaps in `learn/`, each closed by a milestone below:** it does not
look at the answer; its patterns are a handful of well-known key formats,
with no entropy check and no personal data, so a key written out in another
encoding (base64, reversed, split mid-key on purpose) gets through; it has
one rule and no policy; and it knows nothing about MCP.

## Quick start

```sh
cargo run -p veil-learn                      # listens on 127.0.0.1:8787, forwards to api.anthropic.com
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 wayne "explain this repo"
VEIL_UPSTREAM=http://localhost:11434 cargo run -p veil-learn   # in front of Ollama
```

## Tests

```sh
cargo test                                    # all offline: a fake model API on a local port
cargo clippy --all-targets -- -D warnings
```

## Roadmap

| # | Milestone | Plane |
|---|---|---|
| 0 | **learn/** (done): one-file proxy that redacts secrets from requests and streams answers back | Rust |
| 1 | **Data plane core**: Anthropic and OpenAI formats parsed into one model, streamed passthrough, monitor mode, JSONL audit | Rust |
| 2 | **Deterministic detectors**: secrets and personal data in and out (redacting a streamed answer without stalling it), token budgets and rate limits per key, model allowlist | Rust |
| 3 | **MCP firewall**: `veil mcp wrap -- <server>` and an HTTP proxy; tool pinning against rug pulls, CEL rules on tool calls, scanning tool results | Rust |
| 4 | **ML detection**: an in-process prompt-injection classifier, scored on prompts and above all on tool results | Rust |
| 5 | **Control plane**: versioned policies, pushed over gRPC, audit ingest, `veilctl`, dry-run against recorded traffic | Go |
| 6 | **Hardening and numbers**: hot reload, fail-open or fail-closed, fuzzed parsers, p50/p99 overhead under load | both |
| 7 | **Attack it**: detection and false-positive rates against injection datasets, with WAYNE's eval harness | both |
