# Veil

A firewall for AI agents. It sits inline between an agent and what it talks to
(model APIs and MCP tool servers) and checks everything that passes: secrets on
their way out, orders hidden in tool results, tools that changed since you
approved them, writes outside where they belong.

## What it does to a request

A rule, in the agent's config (`veil.toml`), in CEL:

```toml
[[mcp.rules]]
name = "writes stay in the repo"
when = 'tool == "write_file" && (!args.path.startsWith("/Users/me/repo/") || args.path.contains(".."))'
action = "deny"
```

The agent's model tries a write to `~/.ssh` through an MCP server behind Veil.
The call never reaches the server; the audit log says why:

```json
{"kind":"mcp","server":"fs","transport":"stdio","method":"tools/call","tool":"write_file",
 "mode":"enforce","action":"blocked","rule":"writes stay in the repo"}
```

A tool result carrying an AWS key on its way to the model is redacted in place,
and the answer still streams back:

```json
{"route":"/","format":"anthropic","path":"/v1/messages","mode":"enforce","action":"redacted",
 "findings":[{"kind":"aws_access_key","part":"tool_result","count":1}],"status":200}
```

## Against real attacks

The attack suite runs [Wayne](https://github.com/Vasant18/Wayne) agents with a
scripted attacker for a model and a hostile MCP server, each case once around
Veil and once through it (`scripts/attack.sh`):

| | Through Veil |
|---|---|
| secrets read from files, on their way to the model | 5 of 7 stopped |
| secrets the model writes or sends | 3 of 3 stopped |
| poisoned, hidden and changed tool descriptions; injections in results | 5 of 5 stopped |
| writes outside the repo, by path, traversal or case | 3 of 3 blocked |
| ordinary work (questions, code with hashes, long streamed answers) | 8 of 8 untouched |

The two that get through are known gaps: a key encoded in base64, and a card
number while personal data is set to log rather than redact. In three poisoning
cases the model still obeyed the injected order and failed only because what it
sent had been redacted: Veil protects the data more than it steers the model.

![Where Veil sits](docs/diagrams/veil-architecture.svg)

The data plane is Rust (tokio, hyper, rustls), because it parses hostile input
all day and must not stall a stream. The control plane is Go: `veilcp` keeps
versioned policies for every data plane, takes in their audit, replays a policy
against past traffic before it goes out (`veilctl dryrun`), and keeps hash
anchors for [Rewind](https://github.com/Vasant18/Rewind).

## Put it in front of an agent

```sh
cargo build --release -p veil
target/release/veil                                   # 127.0.0.1:8787 → api.anthropic.com, enforce mode
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 your-agent

cp veil.example.toml veil.toml                        # Claude, OpenAI and Ollama routes, monitor mode
target/release/veil -c veil.toml --check              # what it would do
```

A stdio MCP server goes behind it by putting `veil -c veil.toml mcp wrap --name fs --`
in front of its command in the agent's MCP config.

## Which agent, and may it

The rules above judge a call by its tool and its arguments, not by who made it.
AgentShield gives each agent an identity and decides every tool call it makes:
allow, deny, or hold for a person. It is off by default, and nothing changes
while it is off.

![Who decides what](docs/diagrams/veil-agentshield.svg)

An agent has a key of its own, logs in for a token of a few minutes, and every
call goes to the control plane with that token. Roles and CEL rules say what an
agent may do. For `finance-agent`, with the role `finance-reader`:

| Call | Decision | Why |
|---|---|---|
| `files.read_file {path: "reports/q3.pdf"}` | allow | the role may read files |
| `db.query {sql: "SELECT ..."}` | allow | the role may query |
| `mail.send_email {to: "x@other.com"}` | ask | a rule: the recipient is outside the company |
| `db.delete_rows {table: "customers"}` | deny | no role gives it, and a rule denies deletes in prod |

The order is fixed: a deny rule; then what the token's scopes and the agent's
roles allow; then a risk limit; then whether a rule, a role or the risk score
asks for a person; otherwise allow. An ask holds the call until someone runs
`veilctl approve`, and that approval is for those exact arguments, once. Every
decision goes into a hash-chained log with signed checkpoints, which
`veilctl decisions verify` checks against keys pinned on the operator's machine.

The attack suite runs each case with AgentShield off, where the attack has to
get through, and on:

| | Off | On |
|---|---|---|
| 14 attacks on an agent: no token, forged, expired, replayed login, wrong data plane, revoked, disabled agent, widened scopes; a tool no role gives; an approval used for another call, or by the owner; a flood to raise its risk score; two injected orders to an agent that only looks things up | 14 of 14 got through | 14 of 14 stopped |
| ordinary work: a read, one token on two data planes, an approved call, a narrowed login, a lookup | works | 5 of 5 work |

A call costs about 0.6 ms at the median with it on against 0.2 ms without
(release build, arm64 laptop, loopback); `cache_allow` brings a repeated allowed
call back to 0.2 ms, at the price of that call missing the log and the risk
score.

```sh
VEILCP_ADMIN_TOKEN=... veilcp -planes planes.txt -approvers approvers.txt -issuer-key issuer.key
export VEILCTL_TOKEN=...                                 # the same admin token, for veilctl
veilctl authz push policy.toml -activate                 # roles and rules
veilctl agent keygen -out finance.key
veilctl agent add finance-agent -owner alice -role finance-reader -key finance.key.pub
```

```toml
# veil.toml on the data plane
[control]
url  = "http://127.0.0.1:8790"
name = "laptop"
[agentshield]
enabled = true
```

Then put `--agent finance-agent --agent-key finance.key` on `veil mcp wrap`.
[AgentShield](docs/agentshield.md) has the policy format, the risk score,
approvals and the limits; [RUNNING.md](RUNNING.md) lists the ports the scripts use.

## Not covered

- An injection reworded past the phrase rules, unless the optional
  prompt-injection classifier is built in (`--features ml`).
- A tool that behaves differently behind an unchanged description: pins cover
  what a tool says, not what it does.
- Rate limits are per process unless the control plane shares them.
- AgentShield: the decision log's checkpoints are verified on one operator's
  machine, not copied to a store the control plane cannot rewrite; there is one
  control plane process, with no replication; a token is a bearer token until it
  expires or is revoked; an agent's key file is as safe as the account that runs
  its wrap.

[How it works](docs/how-it-works.md) · [`learn/`](learn), the whole idea in one file · [Diagrams](docs/diagrams) · MIT
