# Configuration reference

Three programs take settings: the data plane (`veil`, a TOML file), the control
plane (`veilcp`, flags and environment variables) and the admin tools
(`veilctl`, `veil-assistant`, environment variables). Everything below was read
from the code; where a value is checked at start, a wrong one stops the program
with a message naming the key.

## The data plane: `veil.toml`

`veil -c veil.toml` reads it; `veil -c veil.toml --check` checks it and prints
what it would do. Unknown keys are an error. A working file with comments is
[`examples/veil.toml`](../examples/veil.toml).

### Top level

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8787` | Address to listen on. Requests carry the agents' API keys: keep it on localhost or behind something that authenticates callers. Other addresses start with a warning |
| `mode` | `enforce` | `enforce` redacts and refuses; `monitor` forwards everything unchanged and logs what enforce would have done |
| `fail` | `closed` | What to do with what VEIL cannot check (an unreadable body, a failing detector, an unusable pins file, a compressed answer): `closed` refuses it, `open` lets it through and logs it as unchecked. Limits, the model allowlist, rules and size caps hold either way |
| `audit` | `-` | Where audit lines go: `-` for standard output, or a file to append JSON lines to |
| `allow_models` | any model | A list of model names; a trailing `*` matches a prefix (`claude-sonnet-*`). With a list set, a request that names no model is refused |

### `[detect]`

Each takes `redact`, `log` or `off`.

| Key | Default | What it looks for |
|---|---|---|
| `secrets` | `redact` | Cloud and API keys, tokens, private keys |
| `pii` | `log` | Emails, card numbers, national IDs, phone numbers, IBANs, each checked beyond its shape |
| `entropy` | `log` | Long random-looking strings that match no known key format |
| `injection` | `log` | Injection phrases and invisible text in tool descriptions and results |
| `classifier` | `log` | The optional prompt-injection model's verdict |

### `[limits]`

Per API key (by a fingerprint of the key, never the key). Leave a line out for
no limit; `0` is refused.

| Key | Meaning |
|---|---|
| `requests_per_minute` | A token bucket, with a burst |
| `tokens_per_minute`, `tokens_per_day` | Counted from what answers report, with an estimate reserved for calls in flight |

A key over a limit gets `429` with `Retry-After`. In monitor mode the audit says `would_limit`.

### `[mcp]`

For `veil mcp wrap` and `format = "mcp"` routes.

| Key | Default | Meaning |
|---|---|---|
| `pins` | `~/.config/veil/pins.json` | The file of tool pins |
| `on_change` | `block` | A tool whose description changed since it was pinned: `block` holds it back until `veil mcp approve`, `log` only notes it |
| `on_new` | `allow` | A tool never seen: `allow` pins it on first sight, `block` holds it until approved |
| `strip_invisible` | `true` | Remove zero-width, bidi and tag characters from descriptions and results |
| `default` | `allow` | What a call does when no rule matches: `allow` or `deny` |
| `record_args` | `false` | Log each call's arguments, redacted, so a dry run can replay rules that read them |

Rules are a list of `[[mcp.rules]]` tables, judged in order; the first `deny`
or `allow` decides and `log` rules are noted:

```toml
[[mcp.rules]]
name = "writes stay in src"
when = 'tool == "write_file" && (!args.path.startsWith("src/") || args.path.contains(".."))'
action = "deny"        # deny, allow or log
```

`when` is a [CEL](https://cel.dev) expression over `server`, `tool` and `args`.
A rule that cannot be evaluated counts as matched if it denies, and not if it
allows; a rule that does not parse stops VEIL at start.

### `[classifier]` (build with `--features ml`)

| Key | Default | Meaning |
|---|---|---|
| `model` | none (off) | A directory with `model.onnx`, `tokenizer.json`, `config.json` |
| `threshold` | `0.99` | Score from 0 to 1 at which a string is flagged |
| `parts` | `tool_result`, `tool_spec` | Which parts of a message it reads |
| `min_bytes` | `24` | Shorter strings are not scored |
| `window`, `max_windows` | `256`, `64` | Tokens read at once (16 to 512), and the most windows per string |
| `threads`, `cache` | `4`, `8192` | Threads per string, and verdicts kept |

### `[[routes]]`

At least one route, or the default (everything to the Anthropic API). The
longest matching prefix wins, matched by whole path segments, and the prefix is
stripped before forwarding.

| Key | Meaning |
|---|---|
| `prefix` | The path prefix, like `/openai` or `/` |
| `upstream` | The server to forward to |
| `format` | `auto` (decide from the path), `anthropic`, `openai` or `mcp` (a Streamable HTTP MCP server) |
| `name` | For an MCP route, the server's name in pins, rules, the log and AgentShield permissions |

### `[control]`

Makes this data plane follow a control plane.

| Key | Default | Meaning |
|---|---|---|
| `url` | required | The control plane's address (use `https://` off one host) |
| `name` | none | What this plane calls itself; the control plane checks it against the token |
| `token_env` | `VEIL_PLANE_TOKEN` | The environment variable that holds this plane's token |
| `audit` | `true` | Send audit lines to the control plane too |
| `require` | `false` | Serve nothing until the first policy is applied |

A policy sets `mode`, `fail`, `allow_models`, `[detect]`, `[limits]`, `[mcp]`
(except `pins`) and `[classifier]` (except `model`, `threads`, `cache`). It
cannot set `listen`, `audit`, `routes`, `control`, `agentshield` or the files a
plane keeps; a policy that tries is refused. [`examples/veil-policy.toml`](../examples/veil-policy.toml)
is one. A SIGHUP re-reads the file; keys that need a restart are named in the log.

### `[agentshield]`

Off by default. Needs a `[control]` section.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Ask the control plane about every tool call |
| `approval_wait` | `60s` | The longest a call is held for a person (1s to 10m) |
| `cache_allow` | `0s` | How long an identical allowed call may be reused (at most 1m). Zero asks every time, so every call is decided and logged |

### Command line

```
veil [-c FILE] [--check] [--monitor]
veil mcp wrap --name NAME [--agent NAME --agent-key FILE] -- COMMAND...
veil mcp pins [--name NAME]
veil mcp approve --name NAME [--tool TOOL]
veil classify [--model DIR] [--eval FILE] [--show N] [TEXT...]
veil --version
```

## The control plane: `veilcp`

| Flag | Default | Meaning |
|---|---|---|
| `-listen` | `127.0.0.1:8790` | Address. Off localhost, use TLS or a private network |
| `-db` | `veilcp.db` | The SQLite file that holds all state |
| `-planes` | `planes.txt` | The data planes, one a line: a name and a token. `#` starts a comment |
| `-tls-cert`, `-tls-key` | off | Serve HTTPS |
| `-keep-audit` | `720h` | How long audit lines are kept |
| `-issuer-key` | off | The file that holds the keys that sign agent tokens (made with mode 0600 if missing). Without it AgentShield's tokens, approvals and decision log are off |
| `-approvers` | none | The people who may approve calls, one a line: a name and a token. Needs `-issuer-key` |
| `-record-args` | off | Keep each call's arguments in the decision log, redacted, so a policy can be replayed against them. Needs `-issuer-key` |
| `-seal-key` | the issuer key's path with `.seal` | The file that holds the key that seals long calls waiting for approval (made with mode 0600 if missing). Needs `-issuer-key` |
| `-version` | | Print the version |

| Environment | Meaning |
|---|---|
| `VEILCP_ADMIN_TOKEN` | The admin token, at least 16 characters. Not a flag: a flag shows in the process list |

Every token (admin, each plane, each approver) must be at least 16 characters
and different from the others. Keep the token files at mode 0600.

## The admin tools

| Environment | Used by | Meaning |
|---|---|---|
| `VEILCTL_URL` | `veilctl`, `veil-assistant` | The control plane's address (default `http://127.0.0.1:8790`) |
| `VEILCTL_TOKEN` | `veilctl`, `veil-assistant` | The admin token |
| `VEILCTL_APPROVER_TOKEN` | `veilctl approve`, `deny`, `approvals` | An approver's token. Pages of a long call count as read only when fetched with it |
| `VEILCTL_STATE` | `veilctl` | Where it keeps pinned issuer keys and the last verified checkpoint |
| `VEIL_PLANE_TOKEN` | `veil` | This data plane's token (the name is `[control] token_env`) |
| `VEIL_ASSISTANT_ANTHROPIC_KEY` | `veil-assistant` | A model key for drafting policies. Read from nowhere else |
| `VEIL_ASSISTANT_MODEL` | `veil-assistant` | The model (default `claude-sonnet-5`) |

[AgentShield](agentshield.md) has the authorization policy format.
