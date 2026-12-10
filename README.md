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
| [`dataplane/`](dataplane) | The `veil` binary: routes, both API formats, monitor and enforce modes, answers watched as they stream, a JSONL audit log. |

## What can go wrong, and what VEIL does

The data plane (`dataplane/`):

| Failure | Behaviour | Test |
|---|---|---|
| A secret anywhere in an Anthropic or OpenAI request: system prompt, user turn, tool call, tool result, tool description, even a JSON key | Every decoded string is scanned, whatever its place; the format only labels where it was, for the audit log | `anthropic_parts_are_labelled`, `enforce_redacts_and_audits` |
| A key inside OpenAI tool arguments, which are JSON inside a string, so escaped twice | The arguments are decoded and scanned as JSON, then written back | `openai_tool_arguments_are_decoded_before_scanning`, `openai_route_with_a_prefix` |
| A duplicate JSON key | In enforce mode every JSON body goes upstream as the tree VEIL scanned, re-encoded; the original bytes never do | `duplicate_keys_collapse_to_what_was_scanned` |
| You want to try VEIL on real traffic before trusting it | `mode = "monitor"`: every request goes through byte for byte, and the log says what enforce would have redacted or refused | `monitor_changes_nothing_and_says_what_enforce_would_do` |
| A streamed answer | Every frame reaches the agent as it arrives. A copy is decoded on the side into the model, tokens, stop reason, tool calls and secrets in the answer | `a_stream_passes_through_as_it_comes_and_is_summarised`, `anthropic_stream`, `openai_stream_and_replies` |
| A compressed answer could not be read | VEIL drops the agent's `Accept-Encoding`, so the API answers in plain text | `enforce_redacts_and_audits` |
| A compressed request body, broken JSON, a body over 10 MiB, a path no route serves | Refused (400, 413, 404) with a JSON error both SDKs can read, and logged as `refused` | `what_cannot_be_checked_is_refused_and_logged` |
| A secret in the audit log | Findings are kinds, places and counts. The logged path leaves out the query string; headers are not logged; every free-text field (path, model, notes, the API's error, tool names) is redacted as the record is written | `enforce_redacts_and_audits`, `records_are_scrubbed_before_they_are_written` |
| A body that dodges the JSON scan: a byte-order mark, `Application/JSON` in capitals, valid JSON sent as `text/plain` | Any body that parses as JSON is scanned as JSON. One that does not parse is refused if it should have been JSON: on a route for a known API, by its Content-Type in any case, or by its first byte | `no_way_round_the_json_scan` |
| The disk under the audit log is slow | Records queue for a writer thread and never wait on it; past 4096 queued the newest are dropped, and the next written record says how many | (design) |
| The agent hangs up mid-stream, or the API dies | The record is still written, with `complete: false` and why; a redacted request that then fails upstream is logged as both | `an_agent_that_leaves_mid_stream_is_logged_as_incomplete`, `a_dead_upstream_is_a_502_and_still_logged` |
| A stream that never says it finished | Not counted as complete: a stream needs its stop reason | `unfinished_and_oversized_answers_say_so` |
| An event line that never ends, an event of endless short lines, or an answer too big to decode | The answer still streams through in full; decoding stops and the summary says it was cut | `unfinished_and_oversized_answers_say_so` |
| Ctrl-C or SIGTERM mid-answer | No new connections; answers already streaming get up to 30 s to finish; the audit log is written out before exit | `shutdown_lets_answers_in_flight_finish` |
| Routes like `/openai` and `/openaix` | Matched by whole path segments, longest prefix first, and the prefix is stripped | `routes_match_whole_segments_longest_first` |
| Listening beyond localhost, or sending keys over plain http to another host | Allowed, with a warning at start; a key in the upstream's query string is an error | `mistakes_are_errors_or_warnings` |

The one-file version (`learn/`):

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
cargo build --release -p veil
target/release/veil                          # 127.0.0.1:8787 → api.anthropic.com, enforce, audit to stdout
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 wayne "explain this repo"

cp veil.example.toml veil.toml               # routes for Claude, OpenAI and Ollama, monitor mode
target/release/veil -c veil.toml --check     # what it would do
target/release/veil -c veil.toml
```

One audit line per call:

```json
{"ts_ms":1796913373683,"id":"01a26062-…","route":"/","format":"anthropic","method":"POST",
 "path":"/v1/messages","mode":"enforce","action":"redacted","model":"claude-opus-5","stream":true,
 "findings":[{"kind":"aws_access_key","part":"tool_result","count":1}],"status":200,
 "answer":{"model":"claude-opus-5","stop_reason":"tool_use","usage":{"input":9,"output":21},
           "tool_calls":["read_file"],"bytes":812,"complete":true},
 "upstream_ms":412,"duration_ms":3120}
```

`learn/` runs the same way: `cargo run -p veil-learn`.

## Tests

```sh
cargo test                                    # all offline: a fake model API on a local port
cargo clippy --all-targets -- -D warnings
```

## Roadmap

| # | Milestone | Plane |
|---|---|---|
| 0 | **learn/** (done): one-file proxy that redacts secrets from requests and streams answers back | Rust |
| 1 | **Data plane core** (done): both API formats, labelled parts, streamed passthrough with the answer decoded on the side, monitor mode, JSONL audit, routes, graceful shutdown | Rust |
| 2 | **Deterministic detectors**: secrets and personal data in and out (redacting a streamed answer without stalling it), token budgets and rate limits per key, model allowlist | Rust |
| 3 | **MCP firewall**: `veil mcp wrap -- <server>` and an HTTP proxy; tool pinning against rug pulls, CEL rules on tool calls, scanning tool results | Rust |
| 4 | **ML detection**: an in-process prompt-injection classifier, scored on prompts and above all on tool results | Rust |
| 5 | **Control plane**: versioned policies, pushed over gRPC, audit ingest, `veilctl`, dry-run against recorded traffic | Go |
| 6 | **Hardening and numbers**: hot reload, fail-open or fail-closed, fuzzed parsers, p50/p99 overhead under load | both |
| 7 | **Attack it**: detection and false-positive rates against injection datasets, with WAYNE's eval harness | both |
