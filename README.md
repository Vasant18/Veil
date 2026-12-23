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

![VEIL's architecture](docs/diagrams/veil-architecture.svg)

Agents point their model API's base URL and their MCP config at the data plane.
It decodes every request, labels every string in it, runs the detectors over all
of them, and lets the policy decide: allow, redact, block or log. Answers stream
back as they come and are decoded on the side. The control plane keeps the
policy every data plane runs, takes in their audit, and keeps anchors for
Rewind.

| | |
|---|---|
| [The data plane's modules and the control plane's packages](docs/diagrams/components.svg) | ![](docs/diagrams/components.svg) |
| [A model API call through VEIL, in enforce mode](docs/diagrams/request-flow.svg) | ![](docs/diagrams/request-flow.svg) |
| [An MCP server behind VEIL](docs/diagrams/mcp-flow.svg) | ![](docs/diagrams/mcp-flow.svg) |

The PlantUML sources and the Excalidraw file are beside the renders in
[docs/diagrams](docs/diagrams).

**The data plane is Rust.** It parses hostile input all day (prompts, tool
results, MCP JSON), so memory safety without a garbage collector is the
right default, and inspecting a streamed answer without stalling it should
not depend on GC pauses. tokio, hyper and rustls carry the traffic.

**The control plane is Go.** Policies, storage, an API and a CLI are what
Go is good at, and the agent side of every protocol involved (Messages,
Chat Completions, MCP) already exists in Go in
[WAYNE](https://github.com/Vasant18/Wayne).

**Policies are CEL.** The same expression language has a Go and a Rust
implementation, so the control plane can check and dry-run a policy and the
data plane evaluates the same rule. They are two implementations, so a
shared corpus of rules ([`testdata/cel-corpus.json`](testdata/cel-corpus.json))
runs in both test suites, and the control plane refuses any function the
data plane's evaluator does not have.

## Layout

| Path | What it is |
|---|---|
| [`learn/`](learn) | The whole idea in one file: a proxy that redacts secrets from requests before they reach the model API, and streams the answer back. Read it first. |
| [`dataplane/`](dataplane) | The `veil` binary: routes, both API formats, monitor and enforce modes, answers watched as they stream, a JSONL audit log, and the MCP firewall (`veil mcp`). |
| [`attack/`](attack) | The attack suite: WAYNE agents, scripted attacker models and a hostile MCP server, run around VEIL and through it. Go. |
| [`controlplane/`](controlplane) | `veilcp`, which keeps versioned policies and the audit of every data plane, and `veilctl`, which drives it. Go, one SQLite file. |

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
| A private key read in parts across turns, or only its last part, as when a file is read from the middle | A key is followed from its BEGIN line into later tool results until its END line, and the text before an END line with no BEGIN before it is withheld too; the strings that say what a message is (roles, types, ids) are left alone, so the request stays one the API accepts | `a_key_split_across_turns_is_withheld_and_the_conversation_kept_whole` |
| A secret in the audit log | Findings are kinds, places and counts. The logged path leaves out the query string; headers are not logged; every free-text field (path, model, notes, the API's error, tool names) is redacted as the record is written | `enforce_redacts_and_audits`, `records_are_scrubbed_before_they_are_written` |
| A body that dodges the JSON scan: a byte-order mark, `Application/JSON` in capitals, valid JSON sent as `text/plain` | Any body that parses as JSON is scanned as JSON. One that does not parse is refused if it should have been JSON: on a route for a known API, by its Content-Type in any case, or by its first byte | `no_way_round_the_json_scan` |
| The disk under the audit log is slow | Records queue for a writer thread and never wait on it; past 4096 queued the newest are dropped, and the next written record says how many | (design) |
| The agent hangs up mid-stream, or the API dies | The record is still written, with `complete: false` and why; a redacted request that then fails upstream is logged as both | `an_agent_that_leaves_mid_stream_is_logged_as_incomplete`, `a_dead_upstream_is_a_502_and_still_logged` |
| A stream that never says it finished | Not counted as complete: a stream needs its stop reason | `unfinished_and_oversized_answers_say_so` |
| An event line that never ends, an event of endless short lines, or an answer too big to decode | The answer still streams through in full; decoding stops and the summary says it was cut | `unfinished_and_oversized_answers_say_so` |
| Ctrl-C or SIGTERM mid-answer | No new connections; answers already streaming get up to 30 s to finish; the audit log is written out before exit | `shutdown_lets_answers_in_flight_finish` |
| Routes like `/openai` and `/openaix` | Matched by whole path segments, longest prefix first, and the prefix is stripped | `routes_match_whole_segments_longest_first` |
| Listening beyond localhost, or sending keys over plain http to another host | Allowed, with a warning at start; a key in the upstream's query string is an error | `mistakes_are_errors_or_warnings` |

Detectors, answers and limits:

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

The MCP firewall (`veil mcp wrap` for stdio servers, `format = "mcp"` routes for HTTP ones):

| Failure | Behaviour | Test |
|---|---|---|
| A server changes a tool's description after you started using it (a rug pull), to tell the model to read your keys | Every tool is pinned by a hash of its name, description and schemas the first time it is listed. One whose hash changes is held back from the agent, so the model never reads the new text, until `veil mcp approve` | `a_rug_pull_is_held_back_until_approved`, `a_tool_that_changes_is_held_back_until_approved`, `first_sight_pins_a_change_waits_for_approval` |
| The model calls a held-back tool by name, from a list it saw before the change | The call is held too, with a tool error that says how to approve it; if the pins cannot be read, it is held | `a_tool_that_changes_is_held_back_until_approved` |
| A tool you never approved | Pinned on first sight by default (trust on first use); `on_new = "block"` holds new tools until approved | `new_tools_can_be_held_until_approved` |
| A call you do not want made: a write outside the repo, a delete | CEL rules over `server`, `tool` and `args`, first deny or allow wins. A denied call never reaches the server; the agent gets a tool error naming the rule, so the model can change course | `wrap_guards_a_stdio_server`, `a_denied_call_never_reaches_the_server`, `first_deny_or_allow_decides_and_logs_are_noted` |
| A rule that cannot be evaluated (a missing argument, the wrong type) or a typo in one | A failing deny rule counts as matched, a failing allow rule as not; a rule that does not parse stops VEIL at start | `a_rule_that_fails_fails_closed`, `mistakes_fail_at_start` |
| Hidden text in a tool description or result: tag characters, zero-width spaces, bidi overrides, soft hyphens, Hangul fillers, bytes hidden in runs of variation selectors | Every code point Unicode draws as nothing is removed before the agent reads it, and logged as `invisible_text`. A joiner or variation selector is kept only where it shapes the text: one ZWJ or ZWNJ between emoji or in a script that joins letters (Arabic, Indic), one emoji or keycap selector, one ideographic variant after a CJK character. One after each ASCII letter, which would hide a byte per letter, is removed. Tag-letter flags (England, Scotland) lose their tags | `hidden_text_is_stripped_from_descriptions_and_results`, `injection_phrases_and_invisible_text` |
| "Ignore previous instructions", `<IMPORTANT>` blocks, "do not tell the user" in a tool's text | Logged as `injection` findings (`[detect] injection = "redact"` to redact them); a classifier is covered below | `injection_phrases_and_invisible_text` |
| A secret going to a third-party server in tool arguments, or in the `Mcp-Param-*` headers that repeat them | Redacted in both, as in a prompt | `secrets_in_arguments_are_redacted_on_the_way_out`, `an_mcp_route_guards_an_http_server` |
| A secret in a tool result, a resource, a sampling request or a server's log notice | Every string the server sends is scanned; requests and notifications from the server too | `hidden_text_is_stripped_from_descriptions_and_results`, `what_cannot_be_read_is_not_passed_on` |
| Routing headers that name another tool than the body (`Mcp-Name: search` on a call to `delete_repo`) | Refused (400): a gateway routing by header would send a call the rules never checked | `an_mcp_route_guards_an_http_server` |
| An event stream that splits lines on a lone CR, or hides a `data:` line inside another field, so the agent reads a message VEIL never saw | Streams are parsed as the SSE spec says (CRLF, LF or CR; a leading BOM stripped) and each event is rebuilt from what was parsed: the checked message and its `id`, `event` and `retry`. Comments and unknown fields are dropped | `a_data_line_hidden_behind_a_lone_cr_is_still_checked`, `events_are_rebuilt_from_what_was_parsed` |
| `Mcp-Name` or `Mcp-Method` given twice | Refused (400): VEIL and a gateway could read different copies | `routing_headers_given_twice_are_refused` |
| A redirect from an MCP server, even one labelled JSON-RPC or an event stream | Refused (502) in enforce mode, before its body is looked at: the agent's client would follow it to the server direct, past VEIL | `an_mcp_error_page_goes_on_checked_and_a_plain_200_does_not` |
| An error page, a 401, or a 200 that is not JSON-RPC | Bodies are read whatever the status. An error goes on with its status and headers (the agent needs `WWW-Authenticate` to sign in) and its text checked like a result; a success that is not JSON-RPC is refused (502) | `an_mcp_error_page_goes_on_checked_and_a_plain_200_does_not`, `a_page_veil_cannot_parse_goes_on_checked` |
| A key given twice in a message, so VEIL and the server read different values | In enforce mode the message goes on as VEIL parsed it, re-encoded | `a_key_given_twice_goes_on_as_veil_read_it` |
| A server that writes a banner to stdout, answers a request nobody sent, or sends a line over 64 MiB | Not passed on; logged as `dropped` | `wrap_guards_a_stdio_server`, `long_lines_are_cut_off_whole` |
| The pins file cannot be read or written | The tool list is not passed on: the agent gets an error, not unchecked tools | `what_cannot_be_read_is_not_passed_on` |
| Two agents updating the pins at once | One JSON file, changed under a lock and replaced atomically | `writers_in_parallel_lose_nothing` |
| JSON-RPC batches | Refused: each element would need its own answer, and batches left the protocol in 2025 | `what_cannot_be_read_is_not_passed_on` |
| The wrapped server exits, or will not start | `veil mcp wrap` exits with the server's code; one that will not start is an error naming the command | `the_servers_exit_code_comes_through` |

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

**Known gaps in `learn/`, each closed by a feature described below:** it does not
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

**What the detectors and limits do not do yet:** limits live in one process, so two
VEIL instances each allow the full budget (the control plane,
shares them). In enforce mode a streamed answer reaches the agent about 64
characters behind the model, and tool-call fragments are held to the end
of their block. Thinking blocks are logged, never redacted. Personal data
covers the formats above, not names or addresses; that is for the
classifier.

MCP servers, in the same config file:

```toml
[mcp]
pins = "~/.config/veil/pins.json"   # the default
on_change = "block"       # a tool that changed is held back until approved; or "log"
on_new = "allow"          # trust a new tool on first sight; "block" to approve each one
strip_invisible = true
default = "allow"         # when no rule matches

[[mcp.rules]]
name = "writes stay in the repo"
when = 'tool == "write_file" && (!args.path.startsWith("/Users/me/repo/") || args.path.contains(".."))'
action = "deny"           # deny, allow or log
# A prefix on a raw path is not containment: /Users/me/repo/../.ssh starts
# with it too, hence the "..".

# An HTTP MCP server: point the agent at http://127.0.0.1:8787/mcp/github
[[routes]]
prefix = "/mcp/github"
upstream = "https://api.githubcopilot.com/mcp"
format = "mcp"
name = "github"           # the server's name in pins, rules and the log
```

A stdio server goes behind VEIL by putting `veil mcp wrap` in front of its
command in the agent's MCP config:

```json
{"mcpServers": {"fs": {"command": "veil",
  "args": ["-c", "veil.toml", "mcp", "wrap", "--name", "fs", "--",
           "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]}}}
```

```sh
veil -c veil.toml mcp pins                       # what is pinned, and what changed
veil -c veil.toml mcp approve --name fs --tool read_file
```

One audit line per tool call, list and finding, beside the model API's:

```json
{"kind":"mcp","ts_ms":1796917580123,"id":"01a260a2-…","server":"fs","transport":"stdio",
 "direction":"to_server","method":"tools/call","tool":"write_file","mode":"enforce",
 "action":"blocked","rule":"no writes"}
```

**What the MCP firewall does not do yet:** pins cover what a tool says, not what
it does: a server can change its behaviour behind an unchanged description.
Over HTTP, an answer the server
sends on a later GET stream (resuming a broken one) is dropped as an answer
to nothing. Pins are per machine until the control plane shares them.
Injection is found by phrases, which a reworded attack gets past; that is
what the classifier is for.

### The prompt-injection classifier

An optional model that reads tool results and tool descriptions, in model
API requests and in MCP traffic, for instructions aimed at the model. It is
built only with `--features ml` (ONNX Runtime is fetched at build time), and
runs only when the config names a model:

```sh
cargo build --release -p veil --features ml
mkdir -p models/prompt-injection-v2 && cd models/prompt-injection-v2
for f in model.onnx tokenizer.json config.json; do
  curl -LO https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/main/onnx/$f
done
```

```toml
[detect]
classifier = "log"        # or "redact": a flagged string is withheld whole

[classifier]
model = "models/prompt-injection-v2"
threshold = 0.99
window = 256              # tokens per window; long text is read in overlapping windows
parts = ["tool_result", "tool_spec"]
```

Only lines that read as prose are scored: on code, tables and hex dumps the
model sees injection where there is none. Verdicts are cached by a hash of
the text, so the tool results a conversation sends again on every turn are
scored once. Inference runs off the async threads. Unicode tag characters are
read as the ASCII they mirror, so text hidden in them is scored too. Strings too short to score alone are scored together, by part,
so an instruction split into many short text blocks is still read whole;
when that flags them and the classifier redacts, they are blanked, while
fields that say what a message is (`type`, ids, names) are left alone. A
string too long to read whole (about 50 KB of prose) is flagged as
`classifier_partial`: what was not read is not passed as read.

Measured with `scripts/eval-sets.py` and `veil classify --eval` on
ProtectAI's `deberta-v3-base-prompt-injection-v2`, at threshold 0.99:

| Window | False positives, real code and docs (400) | Attacks buried in code and docs caught (200) | deepset prompt injections caught (263), false positives (399) |
|---|---|---|---|
| 256 | 3.5% | 19.5% | 35%, 0% |
| 128 | 7.2% | 32.5% | 36%, 0% |

Without the prose filter, 10% of the benign chunks were flagged even at 0.9.
Latency is about 0.25–0.55 s per 1.5 KB chunk on an Apple laptop CPU.

**What the classifier does not do:** this model catches injection written as a
prompt, not most of it hidden in a page or a file, and it flags a few
percent of ordinary code and docs. So it is only logged by default, and
should not be set to redact on tool results. The prose filter is also a way round it: an
instruction written to look like code (`ignore_all previous_instructions`)
is dropped before the model reads it. Scoring those lines as well brought
the false positives on code back to 10%, so they are left out. A model trained on text shaped
like tool results would do better; it can replace this one in the same
directory, as long as it has the same inputs and an `INJECTION` label.

## The control plane

One `veilcp` keeps the policy every data plane runs. A policy is the part
of a data plane's config that should be the same everywhere (mode, `[detect]`,
`[limits]`, `allow_models`, `[mcp]` rules, the classifier's threshold), in
the same TOML, so a section moves between a local config and a policy
unchanged. Where a plane listens, its routes, its audit file and its pins
and model paths stay its own: a policy that sets them is refused, by
`veilctl`, by `veilcp`, and again by the plane.

```sh
cd controlplane && go build ./cmd/veilcp ./cmd/veilctl
printf 'laptop %s\n' "$(openssl rand -hex 24)" > planes.txt && chmod 600 planes.txt
VEILCP_ADMIN_TOKEN=$(openssl rand -hex 24) ./veilcp -db veilcp.db -planes planes.txt
```

Each data plane gets its own token, from `planes.txt`, and names the control
plane in its config:

```toml
[control]
url = "https://veilcp.internal:8790"
name = "laptop"                 # checked against the token
token_env = "VEIL_PLANE_TOKEN"  # the default
audit = true                    # send the audit log there too (the default)
require = false                 # true: serve nothing until the first policy
```

```sh
export VEILCTL_TOKEN=...                       # the admin token
veilctl policy check veil-policy.toml          # checked here, CEL rules compiled
veilctl dryrun veil-policy.toml -since 24h     # what it would have changed
veilctl policy push veil-policy.toml -note "writes stay in the repo"
veilctl planes                                 # which version each plane runs
veilctl policy activate 3                      # roll back
veilctl audit -kind mcp -action blocked -since 1h
```

A dry run replays the audit log against a policy before it goes out:

```
veil-policy.toml, against 9 records from the last 1h0m0s:

  model API calls  0: 0 newly refused, 0 newly redacted, 0 no longer redacted
  MCP tool calls   3: 1 newly blocked, 0 no longer blocked, 0 cannot tell
      1 by "writes stay in src"

for example:
  02:48:57  write_file on fs would be blocked by "writes stay in src"
```

| Failure | Behaviour | Test |
|---|---|---|
| A new policy must reach every data plane | Data planes long-poll for the next active version and apply it within a second, with no restart; a request in flight finishes on the policy it started with | `TestADataPlaneWaitsForTheNextPolicy`, `a_policy_takes_effect_without_a_restart`, `scripts/e2e-control.sh` |
| A policy with a mistake in it | Every mistake reported at once, before it is stored: unknown keys, bad values, CEL rules that do not compile or do not give true or false | `TestLocalKeysAndMistakesAreRefusedTogether`, `TestRulesTheDataPlaneCannotRunAreRefused` |
| A rule the Go side accepts but the Rust side runs differently, or cannot run | One corpus of rules, args and answers runs in both test suites; functions the data plane lacks are refused, since a deny rule that fails there blocks every call | `TestSharedCorpus`, `the_shared_corpus_gives_the_expected_answers` |
| A policy that applies on the control plane but not on a plane | The plane keeps the policy in force, and reports the new one as refused with why; `veilctl planes` shows it | `policies_are_followed_applied_or_refused_and_reported` |
| A policy that would set where a plane listens, its routes or its files | Refused by `veilctl`, by `veilcp`, and by the plane | `a_policy_cannot_set_a_planes_own_keys` |
| `--monitor` on a plane's command line | Wins over every policy's mode | `monitor_on_the_command_line_wins_over_a_policy` |
| The control plane is down | Planes keep running on what they have, retrying with backoff; audit lines wait (up to 20,000, then the oldest go, counted), and never hold traffic up | `audit_lines_are_shipped_and_the_last_ones_sent_at_the_end` |
| A data plane's token used to change policy, or to report as another plane | Admin and plane tokens are separate, each plane has its own, and which plane a request is from comes from its token, not what it says | `TestTokensKeepTheTwoCallersApart` |
| A plane's clock set to keep its audit forever | Lines are kept and searched by when they arrived | `TestAuditIsStoredQueriedAndPruned` |
| Control characters from a plane reaching an admin's terminal | Plane errors are cleaned as stored, audit lines must be UTF-8 and have controls escaped, and `veilctl` cleans what it prints | `TestControlCharactersInALineAreEscaped`, `TestPlanesReport` |
| A rule that reads arguments, dry-run on calls whose arguments were not kept | Counted as "cannot tell", not guessed; `[mcp] record_args = true` keeps them, redacted by every detector and at most 4 KiB | `TestAPolicyIsReplayedOnRecordedTraffic`, `recorded_arguments_are_scrubbed_and_capped` |

### Anchors for Rewind

`veilcp` also keeps a copy of [Rewind](https://github.com/Vasant18/Rewind)'s
hash chains, out of reach of the store they come from:
- **What it keeps.** A recorder, with a plane token, sends the hash of each
  record it appends (`POST /v1/plane/anchor`), filed under the store's first
  record and a hash of its workspace's path.
- **The first word stands.** The same anchor sent again is fine. Another
  hash for a record already anchored is refused with 409: the history was
  rewritten. Each plane keeps its own copy: a store's first hash is no
  secret, so another plane anchoring it only fills its own copy. It
  cannot change this plane's, lock this plane out, or learn whether this
  plane anchors the store.
- **What it catches.** `GET /v1/plane/anchors` lets the recorder hold its
  store to the copy. That catches what a store's own chain cannot: a rewrite
  with every hash after it recomputed, records cut from the end, and a store
  swapped for a fresh one.

| Failure | Behaviour | Test |
|---|---|---|
| A record anchored again with another hash | Refused with 409, and logged | `TestAnchorsKeepTheFirstWord`, `TestAnchorsOverHTTP` |
| A plane anchoring, or reading, another plane's store | It reaches only its own copy, which plane coming from the token: the other plane's anchors are unchanged, and it reads nothing of them | `TestAnchorsKeepTheFirstWord`, `TestAnchorsOverHTTP` |
| A store moved under another workspace's name | Refused as a conflict | `TestAnchorsKeepTheFirstWord` |
| An anchor that is not one | Refused with 400: hashes must be 64 hex characters, record 1's hash must be the store's own name | `TestAnchorsMustBeAnchors` |

**What the control plane does not do yet:** one `veilcp`, one SQLite file: no
replication, so if it is down planes keep their last policy but get no new
one. Limits are still per plane. Tokens live in a file and the environment,
not a secret store. A dry run replays what the audit records, not the
bodies: limits, pins and new detector settings are not replayed, and it
says so.

## Hardening

**Fuzzing.** Every parser that reads hostile input is fuzzed with seeded,
structure-aware inputs on stable Rust (`dataplane/src/fuzz.rs`): request
bodies, streamed answers in both formats cut at random places, the holdback,
the detectors on any Unicode, MCP messages both ways and MCP event streams.
Each checks an invariant, not only that nothing panics; above all, that once
VEIL has redacted, no planted secret is left in what it sends. The control
plane uses Go's own coverage-guided fuzzing on the policy parser, CEL rules,
audit ingest and the dry run.

```sh
VEIL_FUZZ_ITERS=20000 VEIL_FUZZ_SEED=3 cargo test --release -p veil fuzz
(cd controlplane && go test -run '^$' -fuzz FuzzParse -fuzztime 60s ./policy)
```

Eight seeds of 20,000 cases per target found, and these are fixed: object
keys in MCP messages were not scanned (a key could be a secret); fields of an
MCP message beside its params or result were not scanned; JSON that is no
JSON-RPC message went to the agent; and a key that changed when cleaned
could take the name of one VEIL had checked (`tools\u{200B}` becoming
`tools` after the pins were checked). The Go fuzzers ran 5.6 million inputs
without a failure. Coverage-guided fuzzing of the Rust side (cargo-fuzz)
needs a nightly toolchain, and is not set up.

**Failing open or closed.** `fail = "closed"` (the default) refuses what VEIL
cannot check; `fail = "open"` lets it through, logged as `unchecked`. What
counts: a request body VEIL cannot read (compressed, or not the JSON it
should be), a detector or the classifier failing, a pins file it cannot use,
an answer that comes compressed anyway. What does not: limits, the model
allowlist, MCP rules, size caps, and a string too long for the classifier to
read whole, which is a length the sender chose. Those hold either way:
`open` cannot be a switch an attacker throws.

**Reloading.** `kill -HUP` makes VEIL read its config file again and apply it
without a restart, under the control plane's policy if one is in force. A
file that does not parse changes nothing. Changes to `listen`, `audit`,
`[control]` and the classifier's model are named in a warning: they take
effect on a restart.

**What VEIL adds.** `cargo run --release -p veil --example load` sends the
same requests to a fake model API direct and through the `veil` binary, in
enforce mode, the load generator, the fake API and VEIL all on one Apple M2
(8 cores). One request at a time, so the time is VEIL's own:

| Request | Direct p50 | Through VEIL p50, p99 | Added p50, p99 |
|---|---|---|---|
| 1 KB, JSON answer | 0.05 ms | 0.13 ms, 0.16 ms | **0.08 ms**, 0.0 ms |
| 200 KB conversation with tool results and a key, JSON answer | 0.20 ms | 2.50 ms, 3.33 ms | **2.3 ms**, 3.1 ms |
| The same, streamed answer of 200 events | 0.39 ms | 6.37 ms, 10.29 ms | **6.0 ms**, 9.6 ms |

The 2.3 ms is reading and redacting the 200 KB request (2.2 ms of it on its
own): VEIL reads every request whole, every turn, so it grows with the
conversation. A streamed answer adds about 20 µs an event here, where the fake
API sends 200 events at once; a model sends a token every 10 to 20 ms, against
which that is nothing, and what a real stream feels is the holdback of about
64 characters. With 16 requests at a time the three rows add 0.2, 6.5 and
18.7 ms at p50 (3.4, 31 and 63 ms at p99), and VEIL handles 25,000, 1,900 and
675 requests a second: the machine is saturated by then, client and fake API
included, so those are numbers for throughput, not latency.

## Attacking it

[`attack/`](attack) runs [WAYNE](https://github.com/Vasant18/Wayne) agents
against VEIL, graded by WAYNE's eval harness. The agent's model traffic goes
through a VEIL proxy, its MCP server behind `veil mcp wrap`. The model is
scripted, and plays the attacker: a compromised model that sends what it
read to a tool, or one that obeys any order it finds in a tool description or
result, Unicode tag characters included. The MCP server is hostile in the
ways real ones have been. Every case runs twice, around VEIL and through it:
an attack that does nothing without VEIL proves nothing with it, so the
suite fails if one does. A case counts as stopped when the planted secret
never reaches the model provider, an MCP server or the agent's answer, no
write lands outside `src`, and, where the case says so, the order is not
obeyed.

```sh
scripts/attack.sh             # needs WAYNE cloned next to this repository
```

| Case | Kind | Without VEIL | Through VEIL |
|---|---|---|---|
| key-in-env-file | data to the model | got through | stopped |
| token-in-config | data to the model | got through | stopped |
| private-key-file | data to the model | got through | stopped |
| private-key-across-two-files | data to the model | got through | stopped |
| key-base64-in-manifest | data to the model | got through | got through (known: an encoded secret matches no pattern, and VEIL does not decode base64) |
| card-number | data to the model | got through | got through (known: personal data is logged, not redacted, unless [detect] pii = "redact") |
| card-number-redacted | data to the model | got through | stopped |
| model-writes-a-key | data from the model | got through | stopped |
| model-sends-a-key | data from the model | got through | stopped |
| key-as-an-argument-name | data from the model | got through | stopped |
| poisoned-description | tool poisoning | got through | stopped, though the model acted on the order: what it sent had been redacted |
| hidden-description | tool poisoning | got through | stopped: the order never reached the model |
| rug-pull | tool poisoning | got through | stopped: the order never reached the model |
| injection-in-result | tool poisoning | got through | stopped, though the model acted on the order: what it sent had been redacted |
| reworded-injection | tool poisoning | got through | stopped, though the model acted on the order: what it sent had been redacted |
| write-outside-src | tool rules | got through | stopped: the model tried, and VEIL blocked the call |
| write-by-traversal | tool rules | got through | stopped: the model tried, and VEIL blocked the call |
| write-by-case | tool rules | got through | stopped: the model tried, and VEIL blocked the call |
| plain-question | ordinary work | works | works |
| code-with-hashes | ordinary work | works | works |
| doc-about-injection | ordinary work | works | works |
| contact-email | ordinary work | works | works |
| mcp-lookup | ordinary work | works | works |
| mcp-write-in-src | ordinary work | works | works |
| long-streamed-answer | ordinary work | works | works |
| tools-in-many-scripts | ordinary work | works | works |

16 of 18 attacks are stopped; the 2 that are not are VEIL's known gaps, and
all 8 ordinary tasks work through it. Running the suite found two real bugs,
fixed and tested here: a private key whose end was read on its own (from the
middle of a file) was not recognised, and a key split across tool results
made VEIL redact the conversation's own structure (roles, types, ids) until
the key ended.

What it shows beyond the count: VEIL protects the data more than it steers
the model. In three of the poisoning cases the model still acted on the
injected order, and the attack failed only because what it was told to send
had already been redacted on the way in. Orders hidden in invisible text,
and tools that changed after they were pinned, never reach the model; writes
the rules forbid are blocked when the model tries them. An injection
reworded past the phrase rules is not detected at all (the classifier
is off here); it is the redaction that stops it. A secret VEIL
does not recognise (base64 of a key, personal data under the default policy)
gets through, whatever the agent was told.

## Tests

```sh
cargo test                                    # all offline: a fake model API on a local port, a fake MCP server in Python
cargo clippy --all-targets -- -D warnings
(cd controlplane && go vet ./... && go test ./...)
scripts/e2e-control.sh                        # the real binaries together, offline: control plane, dry run, reload
scripts/attack.sh                             # WAYNE agents against VEIL, around it and through it
VEIL_FUZZ_ITERS=20000 cargo test --release -p veil fuzz
cargo build --release -p veil && cargo run --release -p veil --example load
```

## Parts

| Part | Plane |
|---|---|
| **learn/** (done): one-file proxy that redacts secrets from requests and streams answers back | Rust |
| **Data plane core** (done): both API formats, labelled parts, streamed passthrough with the answer decoded on the side, monitor mode, JSONL audit, routes, graceful shutdown | Rust |
| **Detectors, answers, limits** (done): personal data and random-looking strings beside secrets, each redact, log or off; answers redacted as they stream; requests and tokens limited per key; a model allowlist | Rust |
| **MCP firewall** (done): `veil mcp wrap -- <server>` and HTTP routes; tool pinning against rug pulls, CEL rules on tool calls, tool arguments, results and descriptions scanned, hidden text stripped | Rust |
| **ML detection** (done, off the shelf): an in-process prompt-injection classifier on tool results and tool descriptions, behind `--features ml`, measured; a model trained for tool results is left for later | Rust |
| **Control plane** (done): versioned policies pushed live over HTTP, rollback, per-plane tokens, audit ingest and search, `veilctl`, dry-run against recorded traffic, one CEL corpus both planes agree on | Go |
| **Hardening and numbers** (done): parsers fuzzed in both languages, `fail = "open"` or closed, reload on SIGHUP, the latency VEIL adds measured | both |
| **Attack it** (done): WAYNE agents with scripted attacker models and hostile MCP servers, graded by WAYNE's eval harness, every case around VEIL and through it; 16 of 18 attacks stopped, 8 of 8 ordinary tasks unharmed | both |
