# Operating VEIL

Day-to-day: checking it works, reading what it did, changing policy safely,
handling an ask, rotating secrets, and what to do when something goes wrong.
[Deploying VEIL](deploy.md) comes first; [configuration](configure.md) lists
every setting.

## Is it working?

| Check | How |
|---|---|
| The control plane is up | `curl http://HOST:8790/healthz` prints `ok` |
| Every data plane is following | `veilctl planes`: each plane, the policy version it runs, `applied` or `waiting` or an error, and when it was last seen |
| The data plane is up | It has no health endpoint yet. Check the port, or request a path no route serves: VEIL answers `404` with a JSON error |
| Traffic is passing | `veilctl audit -limit 5`, or the audit file |
| AgentShield is deciding | `veilctl decisions list -limit 5`, and `veilctl decisions verify` |

A plane in state `waiting` has not received a policy yet (none is active, or it
cannot reach the control plane) and runs on its local file. If a policy it is
sent will not apply, the plane keeps the one in force, says so in its log
(`refused policy N ... the one in force stays`) and reports the error to
`veilctl planes`.

## Reading the audit

One JSON line per call. Model calls have `"route"` and `"format"`; MCP calls have
`"kind":"mcp"`, a `"server"` and a `"tool"`. The fields to look at:

| Field | Meaning |
|---|---|
| `mode` | `enforce` or `monitor` |
| `action` | What VEIL did (below) |
| `findings` | A list of `{kind, category, part, count, act}`: what was found and where (`user`, `tool_result`, `tool_spec`, ...). Never the value |
| `key` | A short fingerprint of the API key, to tell callers apart |
| `answer` | The model's side: model, stop reason, token usage, tool calls, and whether the stream was `complete` |
| `rule` | For an MCP call a rule refused: its name |
| `agent`, `decision`, `decided_by`, `approval` | AgentShield: who, the answer and why |

| `action` | Meaning |
|---|---|
| `forwarded` | Passed, nothing found |
| `redacted` | Passed with findings replaced by `[REDACTED:kind]` |
| `refused` | Not passed: VEIL could not check it, or no route matched |
| `limited` | Not passed: the key is over a limit (`429`) |
| `blocked` | An MCP call a rule denied; the server never saw it |
| `held_back` | A tool changed or new, held until `veil mcp approve` |
| `shield_denied`, `shield_held` | AgentShield refused the call, or held it and nobody approved |
| `unchecked` | Passed without a check because `fail = "open"` and it could not be done |
| `would_redact`, `would_refuse`, `would_limit`, `would_block`, `would_hold_back`, `would_shield_deny`, `would_shield_hold` | Monitor mode: passed unchanged; this is what enforce would have done |

Some ways to ask the control plane's copy of the audit (the last 24 hours by
default):

```sh
veilctl audit -action redacted -limit 20          # what was redacted
veilctl audit -kind mcp -action blocked           # tool calls a rule refused
veilctl audit -plane ci-runners -since 2h
```

## Changing policy safely

A policy is the part of a config that should be the same everywhere. Versions
are kept, and the active one is what every plane follows.

1. Write it, or change [`examples/veil-policy.toml`](../examples/veil-policy.toml).
   `veilctl policy check policy.toml` reads it and says every mistake at once.
2. `veilctl dryrun policy.toml -since 24h` replays the last day's audit against
   it: how many model calls would be newly refused or redacted, how many tool
   calls newly blocked, and what it cannot tell (calls whose arguments were not
   recorded: set `record_args = true` in a policy first). It does not replay
   limits, pins or new detector settings, and says so.
3. `veilctl policy push policy.toml -note "why"` stores it and **makes it
   active**; planes pick it up within moments. `veilctl planes` shows who has it.
4. To go back: `veilctl policy list`, then `veilctl policy activate N`.

A policy is not a patch. It is laid over each plane's own `veil.toml` and
replaces the policy before it, so a key it leaves out takes the file's value, not
the previous policy's. A policy that leaves out `mode` runs a plane whose file
says `monitor` in monitor mode, and redacts nothing. State `mode` (and every
setting you rely on) in every policy; start from `examples/veil-policy.toml`.
The dry run does not replay a change of `mode` or of what a policy leaves out.

Start new policy in `mode = "monitor"` and move to `enforce` when the
`would_*` lines are the ones you meant.

## Agents and approvals (AgentShield)

```sh
veilctl agent keygen -out finance.key                    # on the agent's host
veilctl agent add finance-agent -owner alice -role finance-reader \
    -attr team=finance -attr env=prod -key finance.key.pub
veilctl authz check authz-policy.toml
veilctl authz explain -agent finance-agent -server mail -tool send_email \
    -args '{"to":"x@other.com"}'                          # what would be decided, and why
veilctl authz push authz-policy.toml -activate -note "finance"
```

When a call is an `ask`, the agent waits. An approver sees it and answers:

```sh
veilctl approvals                       # what is waiting, with the exact arguments
VEILCTL_APPROVER_TOKEN=... veilctl approve REQUEST -note "checked with finance"
VEILCTL_APPROVER_TOKEN=... veilctl deny REQUEST
```

An approval is for those arguments, once, and counts only if the agent, its
roles, the policy and the token are unchanged when the call is decided again.
If nobody answers within `approval_wait` the agent gets a tool error that names
the request.

| Task | Command |
|---|---|
| Stop an agent at once | `veilctl agent disable NAME` (every token for it ends) |
| End one token | `veilctl token revoke JTI` |
| Give an agent a new key | `veilctl agent key add NAME FILE.pub`, then `veilctl agent key remove NAME KID` |
| See what is calling with no identity | `veilctl agent unknown` |
| Why is an agent's risk high | `veilctl agent risk NAME` |

## The decision log

Every decision, approval and identity change goes in a hash chain with signed
checkpoints. To check it against keys you pinned, not keys the server serves:

```sh
veilctl issuer pin                       # shows the issuer key's fingerprint; compare it by eye
veilctl issuer pin -confirm FINGERPRINT  # remember it on this machine
veilctl decisions checkpoint             # sign a checkpoint now
veilctl decisions verify                 # walk the chain; it must start at 1 and extend what you saw last
veilctl decisions list -from 1 -limit 50
```

Run `verify` on a schedule from a machine that is not the control plane. A log
that has been cut, rewritten or rolled back fails it. The audit lines are
pruned after `-keep-audit` (30 days); the decision log is not.

## Rotating secrets

| Secret | How |
|---|---|
| The admin token | Change `VEILCP_ADMIN_TOKEN`, restart `veilcp`, update `VEILCTL_TOKEN` where it is used |
| A plane's token | Change its line in `planes.txt` and the plane's `VEIL_PLANE_TOKEN`; restart `veilcp` (it reads the file at start) |
| An approver's token | The same, in `approvers.txt` |
| The issuer key (signs agent tokens) | `veilctl issuer rotate`. The retired key keeps checking tokens for as long as a token can live, then its secret half is erased and only the public half stays, so old checkpoints still verify. Pin the new key afterwards |
| An agent's login key | Add a new key, remove the old (above) |

## When something goes wrong

| What you see | What it means and what to do |
|---|---|
| Agents get `429` | A key is over `requests_per_minute`, `tokens_per_minute` or `tokens_per_day`. `Retry-After` says when. Raise the limit in a policy |
| `403` naming a model | `allow_models` does not list it, or the request names no model |
| `400`, "two different keys" | One request carried a different API key in `x-api-key` and `Authorization`. VEIL refuses it so the count cannot be dodged |
| `400` or `413` | The body is not valid JSON, is compressed, or is over 10 MiB: VEIL will not forward what it cannot check |
| `502`, "compressed" | The upstream compressed its answer anyway. In enforce mode VEIL will not pass what it cannot read |
| A secret was not redacted | Is the plane in `monitor`? Is `[detect] secrets` set to `log`? Keys in an unknown format may only be flagged `high_entropy`. Base64-encoded keys are a known gap |
| A tool disappeared from the agent | It changed since it was pinned (`held_back`). Read what changed (`veil mcp pins`), then `veil mcp approve --name NAME --tool TOOL` |
| Tool calls are refused with a rule's name | The rule did what it says. `veilctl dryrun` shows which calls a rule would catch |
| An agent's call says "no role of ... allows" | It has no role that grants the tool. `veilctl authz explain` shows the decision and the step |
| An ask is never answered | Check `veilctl approvals`. Is an approver's token set? Did `approval_wait` run out? |
| `veilctl decisions verify` fails | Do not clear it. Compare with a copy of the database, and see [AgentShield](agentshield.md) for what each failure means |
| The plane says `refused policy` | The policy would not apply on that plane (for instance it needs a file the plane does not have). The old one stays; read the error in `veilctl planes` |
| `veilcp` will not start | It names the cause: a token under 16 characters, two the same, a missing issuer key with `-approvers`, a token file it cannot read |

## Limits worth knowing

Rate limits are per process, not shared across planes. There is one control
plane process and one SQLite file. A held stdio call blocks the wrap's other
messages while it waits. AgentShield's tokens are bearer tokens. The
[README](../README.md) lists what VEIL does not cover.
