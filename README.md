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

Detectors, answers and limits (milestone 2):

| Failure | Behaviour | Test |
|---|---|---|
| Personal data in a prompt or an answer: emails, card numbers, US SSNs, international phone numbers, Aadhaar and PAN numbers, IBANs | Found and, by default, logged rather than redacted (`[detect] pii = "redact"` to redact). Each kind is checked beyond its shape (Luhn, Verhoeff, mod 97), and a number glued to letters or dashes (a UUID's last group) does not count | `personal_data_is_checked_beyond_its_shape`, `logged_findings_do_not_count_as_redactions` |
| A key in no known format | Long runs with both cases, digits and high entropy are flagged `high_entropy` (logged by default); hex hashes, UUIDs, joined words and base64 blobs over 512 bytes are not | `entropy_finds_unknown_keys_but_not_hashes_or_words` |
| Two findings over the same text | Merged into one span in a single sweep; it is redacted if any of them is set to redact, so a logged hit never shields a redacted one and a short match never leaves a longer one's tail | `overlaps_merge_and_a_logged_hit_never_shields_a_redacted_one` |
| Digits from other scripts where a rule expects ASCII | Rules match ASCII digits only and every check is total; a detector that panicked anyway would refuse the request (500) and still log it | `digits_from_other_scripts_do_not_panic` |
| The model writes a secret, split across two events, or across network reads | Enforce mode rewrites the stream: each content block goes through a holdback that sends what is safe and holds the last 64 characters plus any key-like run still being written. The key is redacted before any of it is sent, and the rest arrives intact | `a_key_split_anywhere_never_leaves_and_the_rest_arrives_intact`, `anthropic_stream_is_redacted_across_events_and_network_reads`, `enforce_redacts_a_secret_the_model_streams` |
| The model writes a private key | The marker goes out at its BEGIN line, and everything to its END line is dropped as it arrives | `a_private_key_is_cut_from_its_begin_line_to_its_end_line` |
| A key in streamed tool-call JSON, behind an escape (`\u0041KIA`, or right after `\n`) | The fragments are decoded with a map back to the raw bytes; a hold never splits an escape | `tool_input_json_is_matched_decoded` |
| A secret that never ends | Past 8 KiB held, its marker goes out and the rest of the run is dropped, rather than holding it without end | `a_secret_that_never_ends_is_cut_off_not_held_forever` |
| OpenAI `n > 1` | Every choice is held and redacted on its own | `every_choice_is_redacted_when_n_is_more_than_one` |
| A whole JSON answer | Read whole (up to 16 MiB), redacted string by string, sent with a new Content-Length | `enforce_redacts_a_whole_json_answer`, `a_whole_reply_is_redacted_but_thinking_is_not` |
| A secret inside a thinking block | Passed untouched and logged: Claude signs thinking blocks and checks them when the agent sends them back, so an edited one would break the conversation | `thinking_passes_untouched` |
| A streamed event that never ends | The stream stops with an error event: what cannot be checked is not sent | `an_event_that_never_ends_stops_the_stream` |
| A key sending too many requests, or spending too many tokens | 429 with `Retry-After`, per key fingerprint (12 hex digits of its SHA-256; the key itself is never kept). Requests per minute from a token bucket; tokens per minute and per day from what answers report | `a_key_over_its_limits_gets_429_and_others_do_not`, `requests_per_minute_allow_a_burst_then_refill`, `tokens_are_settled_from_the_answer_and_refused_until_the_window_turns` |
| Many requests at once, before any has reported its tokens | Each reserves an estimate (its size and the largest of its `max_tokens` fields) before the call; new ones are refused while spent and reserved tokens fill the window, and a key with tokens in flight is never pruned | `requests_in_flight_count_against_the_budget` |
| An answer VEIL cannot read, on a path it does not parse | Usage is read from any JSON or stream answer; one that reports none spends its estimate | `an_answer_with_no_usage_spends_the_estimate`, `an_answer_in_no_known_format_still_counts_its_tokens` |
| A junk key in `x-api-key` and the real one in `Authorization`, to dodge the count | Two different keys in one request are refused (400) | `two_different_keys_in_one_request_are_refused`, `keys_are_fingerprinted_and_two_keys_are_refused` |
| A flood of made-up keys to push a real key's state out of the table | The table has a hard size; keys the upstream never accepted are forgotten first | `made_up_keys_cannot_push_out_a_real_one` |
| A model you did not allow, nested in a batch, or no model at all | Every `model` the body names must be on `allow_models`, and a POST to a known API must name one (403) | `only_allowed_models_go_through`, `the_allow_list_covers_every_model_and_calls_that_name_none` |
| Monitor mode and limits | Nothing is refused; the record says `would_limit` | `monitor_mode_only_notes_a_key_over_its_limit` |
| An upstream that compresses its answer anyway | VEIL asks for plain answers; in enforce mode one that still comes compressed is refused (502), since it could not be checked | `a_compressed_answer_is_not_passed_on_unchecked` |
| A credential in the query string (`?key=…`) | Refused: VEIL counts keys from headers, so one passed this way would go uncounted | `a_key_in_the_query_string_is_refused`, `credentials_in_the_query_string_are_refused` |
| A huge `max_tokens`, to wrap the budget arithmetic | Estimates are capped and every sum saturates | `huge_numbers_saturate_rather_than_wrap` |
| With `allow_models` set, a body that names no model (a file upload, a form) | Refused (403): what cannot be told apart is not let through | `with_an_allow_list_a_body_that_names_no_model_is_refused` |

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

Detection, limits and models, in the same config file:

```toml
allow_models = ["claude-opus-5", "claude-sonnet-*", "gpt-5*"]

[detect]                  # each one redact, log or off
secrets = "redact"        # default
pii = "log"               # default: your own email in a prompt is usually meant
entropy = "log"           # default: a hash is not a key

[limits]                  # per API key, across routes
requests_per_minute = 60
tokens_per_minute = 200000
tokens_per_day = 5000000
```

**What milestone 2 does not do yet:** limits live in one process, so two
VEIL instances each allow the full budget (the control plane, milestone 5,
shares them). In enforce mode a streamed answer reaches the agent about 64
characters behind the model, and tool-call fragments are held to the end
of their block. Thinking blocks are logged, never redacted. Personal data
covers the formats above, not names or addresses; that is for the
classifier in milestone 4.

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
| 2 | **Detectors, answers, limits** (done): personal data and random-looking strings beside secrets, each redact, log or off; answers redacted as they stream; requests and tokens limited per key; a model allowlist | Rust |
| 3 | **MCP firewall**: `veil mcp wrap -- <server>` and an HTTP proxy; tool pinning against rug pulls, CEL rules on tool calls, scanning tool results | Rust |
| 4 | **ML detection**: an in-process prompt-injection classifier, scored on prompts and above all on tool results | Rust |
| 5 | **Control plane**: versioned policies, pushed over gRPC, audit ingest, `veilctl`, dry-run against recorded traffic | Go |
| 6 | **Hardening and numbers**: hot reload, fail-open or fail-closed, fuzzed parsers, p50/p99 overhead under load | both |
| 7 | **Attack it**: detection and false-positive rates against injection datasets, with WAYNE's eval harness | both |
