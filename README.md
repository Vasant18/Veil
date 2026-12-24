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

With AgentShield on, each agent has an identity and a key, logs in for a
short-lived token, and every tool call it makes is decided by the control
plane: allow, deny, or hold for a person to approve. Roles and CEL rules say
who may do what; a risk score tightens that for an agent that misbehaves;
decisions go into a hash-chained log whose checkpoints are signed and checked
on the operator's machine. It is off by default and changes nothing when off.
See [AgentShield](docs/agentshield.md); [RUNNING.md](RUNNING.md) lists the
ports the scripts use.

## Not covered

- An injection reworded past the phrase rules, unless the optional
  prompt-injection classifier is built in (`--features ml`).
- A tool that behaves differently behind an unchanged description: pins cover
  what a tool says, not what it does.
- Rate limits are per process unless the control plane shares them.

[How it works](docs/how-it-works.md) · [`learn/`](learn), the whole idea in one file · [Diagrams](docs/diagrams) · MIT
