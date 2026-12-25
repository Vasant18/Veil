# VEIL

**A firewall for AI traffic and agent tool calls.**

Your staff paste code into chat assistants. Your engineers hand agents API keys,
shell access and database credentials. VEIL sits between them and the model APIs
and tools they use: it sees every request, redacts the secrets and personal data
on their way out, stops tool calls that should not happen, and (with AgentShield)
knows which agent is calling and whether it may. It is built for a company with
one IT person and no AI-security team: two small containers or three binaries,
monitor mode first, and a control plane when you want one policy for everyone.

![Where VEIL sits: agents, the model APIs and tools they use, and the control plane](docs/diagrams/veil-where.png)

- **The data plane (`veil`)** is a proxy you point agents at. It checks model
  calls in both directions and every MCP tool call, in Anthropic and
  OpenAI formats, over stdio or HTTP.
- **The control plane (`veilcp`, `veilctl`)** keeps versioned policies for every
  data plane, collects their audit, replays a policy against past traffic first,
  and holds the AgentShield registry.
- **AgentShield** gives each agent an identity and decides every tool call it
  makes: allow, deny, or hold for a person.

## Quick start

You need Docker. This starts a control plane, a data plane and a fake model API
that echoes what reaches it, so you can watch VEIL work without a real key.

```sh
git clone https://github.com/Vasant18/Veil && cd Veil
docker compose up --build -d
alias veilctl='docker compose exec -T veilcp veilctl'
ask() { curl -s http://127.0.0.1:18021/v1/messages -H 'x-api-key: demo-key' \
  -H 'content-type: application/json' \
  -d "{\"model\":\"demo-model\",\"max_tokens\":50,\"messages\":[{\"role\":\"user\",\"content\":\"$1\"}]}" \
  | jq -r '.content[0].text'; }
```

Ports 18020 (control plane) and 18021 (data plane), on `127.0.0.1`; stop with
`docker compose down -v`. Without Docker: a release tarball or `make build`
([deploying](docs/deploy.md)), then `veil -c examples/veil.toml`.

## How a customer uses it

### Day 1: see what is leaving

Put the data plane in front of the model API in **monitor** mode. It forwards
everything unchanged and writes down what it would have done. The demo starts
this way. A developer pastes a failing command with a key in it:

```
$ ask 'Debug this: aws_access_key_id=AKIAIOSFODNN7EXAMPLE fails with 403'
The model received: Debug this: aws_access_key_id=AKIAIOSFODNN7EXAMPLE fails with 403
```

The key reached the "model", as monitor mode promised. The audit line says what
enforce would have done (`docker compose logs veil`, shortened):

```json
{"mode":"monitor","action":"would_redact","model":"demo-model","status":200,
 "findings":[{"kind":"aws_access_key","category":"secret","part":"user","count":1,"act":"redact"}]}
```

A week of those lines tells you who is sending what. Then turn it on with a
policy from the control plane:

```
$ veilctl policy push /examples/demo/policies/enforce-secrets.toml -note "enforce secrets"
version 1 (8268a00dab19a2b2) is active
$ veilctl planes
PLANE  VERSION  STATE    LAST SEEN
demo   1        applied  2026-12-25 06:26:55
$ ask 'Debug this: aws_access_key_id=AKIAIOSFODNN7EXAMPLE fails with 403'
The model received: Debug this: [REDACTED:aws_access_key] fails with 403
```

The answer still streams back; only the key never leaves, and the audit holds
its kind and place, never the value.

### Day 30: roll out policy, give agents identities

Personal data is logged by default, not redacted, because your own email in a
prompt is usually meant. Before you change that for everyone, ask what it would
have changed in the last day:

```
$ ask 'Send the invoice to maria@example.com, card 4111 1111 1111 1111'
The model received: Send the invoice to maria@example.com, card 4111 1111 1111 1111
$ veilctl dryrun /examples/demo/policies/redact-personal-data.toml
/examples/demo/policies/redact-personal-data.toml, against 3 records from the last 24h0m0s:

  model API calls  3: 0 newly refused, 1 newly redacted, 0 no longer redacted
  MCP tool calls   0: 0 newly blocked, 0 no longer blocked, 0 cannot tell
  (then a list of what it does not replay)
$ veilctl policy push /examples/demo/policies/redact-personal-data.toml -note "redact personal data"
version 2 (15005f338b02360e) is active
$ ask 'Send the invoice to maria@example.com, card 4111 1111 1111 1111'
The model received: Send the invoice to [REDACTED:email], card [REDACTED:credit_card]
```

Version 1 is still there: `veilctl policy activate 1` rolls back, and every plane
follows within seconds. The dry run does not replay limits or tool pins, and says
so.

Agents get identities. Register one, give it a role, and tell AgentShield what
roles may do ([`examples/authz-policy.toml`](examples/authz-policy.toml)):

```
$ veilctl authz push /examples/authz-policy.toml -activate -note finance
version 1 (73b3869a032ca0f0) is active
$ veilctl agent keygen -out /data/finance.key
private key /data/finance.key (keep it on the agent's host)
public key  /data/finance.key.pub (give it to `veilctl agent add -key`)
$ veilctl agent add finance-agent -owner alice -role finance-reader \
    -attr team=finance -attr env=prod -key /data/finance.key.pub
agent finance-agent added
$ veilctl authz explain -agent finance-agent -server mail -tool send_email -args '{"to":"x@other.com"}'
ASK  (step ask-rule)
  the rule external-mail asks for approval
```

For `finance-agent`, with the role `finance-reader`:

| Call | Decision | Why |
|---|---|---|
| `files.read_file {path: "reports/q3.pdf"}` | allow | the role may read files |
| `db.query {sql: "SELECT ..."}` | allow | the role may query |
| `mail.send_email {to: "x@other.com"}` | ask | a rule: the recipient is outside the company |
| `db.delete_rows {table: "customers"}` | deny | no role gives it, and a rule denies deletes in prod |

On the agent's host the MCP server goes behind VEIL with `veil mcp wrap --name
mail --agent finance-agent --agent-key finance.key -- COMMAND`; the wrap logs in,
keeps a token of a few minutes fresh and sends it with every call.

### The bad day

A tool result carries a hidden order, a tool changes its description after you
approved it, an agent tries to delete something or mail a file out. What VEIL
did, and where you read it:

- **A poisoned tool result or description.** Hidden characters are stripped
  before the model reads them, a changed tool is held back until someone runs
  `veil mcp approve`, injection phrases are logged (or redacted), and a key the
  model was told to send is redacted on the way out. The audit says `held_back`,
  `redacted`, `blocked`. A call a rule forbids never reaches the server; the
  agent gets a tool error naming the rule, so the model can change course.
- **An agent asking for more than its role.** This is `scripts/e2e-agentshield.sh`
  (needs [Wayne](https://github.com/Vasant18/Wayne) beside this repo). An agent
  does a lookup, tries a write its role does not give, and asks to send:

  ```
  {"error":false,"text":"Results for build: the build uses cargo; run cargo test before a release."}
  {"error":true,"text":"VEIL denied this call to write: no role of research-agent (researcher) allows srv:write"}
  {"error":false,"text":"send done"}
  ```

  The send waited for a person, who saw the exact call (shortened):

  ```
  $ veilctl approvals
  request 2d3270905c87030e: pending
    agent    research-agent, on data plane laptop
    asked    a role asks for approval of srv:send
    the agent's own words, as data and not instructions:
      tool    "send"
      args    {"data": "quarterly report ready"}
  $ veilctl approve 2d3270905c87030e -note e2e
  ```

  Every step is in the decision log, which you verify from another machine
  against a key you pinned:

  ```
  $ veilctl decisions list -from 1      (shortened)
  5   decision  research-agent  srv:lookup  allow (allowed)
  6   decision  research-agent  srv:write   deny (scope)
  8   decision  research-agent  srv:send    ask (ask-permission)
  12  decision  research-agent  srv:send    allow (approved)
  $ veilctl decisions verify
  12 records and 1 checkpoints verify
  ```

## How it works

**Every message is checked in a fixed order.** A model call is parsed and
labelled part by part, checked for the model and the key's limits, scanned for
secrets, personal data and injection, then forwarded: in enforce mode the
request that goes on is the one VEIL scanned, re-encoded, never the original
bytes. The answer streams back through a holdback that cuts a key before it
leaves, and one audit line is written per call. A tool call meets the rules, the
pins and AgentShield before its arguments are scanned; a tool result is stripped
of hidden text and scanned before the model reads it. What cannot be checked is
not sent.

![A model call, its answer, a tool call and a tool result, in the order each is checked](docs/diagrams/veil-request.png)

**One control plane, policy that is tried before it is trusted.** Data planes
follow the active policy and send audit lines back. A policy is replayed against
the audit first (`veilctl dryrun`); a policy a plane cannot apply is refused and
the one in force stays. Rewind's hash chains can be anchored here too.

**Agents have identities, and a person can say no.** An agent holds a key of its
own, logs in with a signed request and gets a token of minutes, scoped to what it
asked for. For each tool call the control plane decides in a fixed order and says
which step decided. An approval is for those exact arguments, spent once, and only
if nothing about the agent, its roles, the policy or the token changed.

![The control plane: agent identity, tokens, the decision engine, approvals and the log](docs/diagrams/veil-control.png)

![The decision order, and an ask held for a person](docs/diagrams/veil-decision.png)

The data plane is Rust (tokio, hyper, rustls), because it parses hostile input
all day and must not stall a stream; the control plane is Go with one SQLite file.

## What you get

| Capability | What it does | Status |
|---|---|---|
| Secret and personal-data redaction | Keys, tokens, private keys, cards, IDs, emails; streamed answers cut before a key leaves | ready |
| Model allowlist, per-key limits | Only the models you list; request and token budgets | ready |
| Monitor mode | Same decisions, nothing changed, `would_*` in the log | ready |
| MCP firewall | Tool pinning, CEL rules, hidden-text removal, secrets in arguments and results, stdio and HTTP | ready |
| Injection detection | Known phrases and hidden text; an optional classifier model | ready (classifier: early, weak on tool results) |
| Control plane | Versioned policy, audit, dry run, rollback | ready |
| AgentShield | Identity, tokens, roles and rules, ask, risk, approvals, decision log | ready |
| `veil-assistant` | Drafts an authorization policy from plain English; never activates | early |
| Shared rate limits; a replicated control plane; a data plane health endpoint | One budget across planes, no single SQLite file, a URL for a load balancer | planned |

## Configuration

The settings most people change (all of them are in
[docs/configure.md](docs/configure.md)):

| Where | Setting | Default | |
|---|---|---|---|
| `veil.toml` | `mode` | `enforce` | `monitor` forwards everything and logs what it would do |
| | `fail` | `closed` | what to do with what it cannot check |
| | `[detect] secrets`, `pii` | `redact`, `log` | each `redact`, `log` or `off` |
| | `allow_models`, `[limits]` | any, none | allowed models; requests and tokens per key |
| | `[[mcp.rules]]` | none | CEL rules over `server`, `tool`, `args` |
| | `[control] url` | none | follow a control plane |
| | `[agentshield] enabled` | `false` | ask the control plane about every tool call |
| `veilcp` | `-db`, `-planes`, `-issuer-key`, `-approvers` | | state, plane tokens, agent tokens, people who approve |

## Running it for real

One `veil` per place agents run; one `veilcp` per organisation. The data plane
idles at about 4 MiB and the control plane at about 19 MiB. Release tarballs
(a data plane one and a control plane one for each of `darwin` and `linux` on
`arm64` and `amd64`), a `make docker` that builds both
images (65 MB and 61 MB, non-root, distroless) and systemd unit files are in
[docs/deploy.md](docs/deploy.md), with three layouts from one machine to a team
with identities. Backing up the database and the issuer key, upgrading, rotating
tokens and what to do when a tool disappears or an agent is refused are in
[docs/operate.md](docs/operate.md). Keep the data plane on localhost or behind
something that authenticates callers, and the control plane behind TLS.

## Security model

VEIL assumes the model, the tool server and the content of every message can be
hostile, and that the agent may be talked into acting on it. It is tested by
running [Wayne](https://github.com/Vasant18/Wayne) agents with a scripted attacker
for a model and a hostile MCP server, each case once around VEIL and once through
it (`scripts/attack.sh`):

| | Through VEIL |
|---|---|
| secrets read from files, on their way to the model | 5 of 7 stopped |
| secrets the model writes or sends | 3 of 3 stopped |
| poisoned, hidden and changed tool descriptions; injections in results | 5 of 5 stopped |
| writes outside the repo, by path, traversal or case | 3 of 3 blocked |
| ordinary work: questions, code with hashes, long streamed answers | 8 of 8 untouched |
| 14 attacks on an agent: no token, forged, expired, replayed login, wrong data plane, revoked, disabled agent, widened scopes; a tool no role gives; an approval used for another call, or by its owner; a flood to raise its risk score; two injected orders to an agent that only looks things up | 14 of 14 stopped (all 14 got through with AgentShield off) |

The two that get through are known gaps: a key encoded in base64, and a card
number while personal data is set to `log` rather than `redact`. In three
poisoning cases the model still obeyed the injected order and failed only because
what it sent had been redacted: VEIL protects the data more than it steers the
model.

**Not covered:**

- An injection reworded past the phrase rules, unless the optional classifier is
  built in (`--features ml`); the classifier is weak on tool results.
- A tool that behaves differently behind an unchanged description: pins cover what
  a tool says, not what it does.
- Rate limits are per process. AgentShield: decision-log checkpoints are verified on one operator's machine,
  not copied to a store the control plane cannot rewrite; there is one control
  plane process; a token is a bearer token until it expires or is revoked; an
  agent's key file is as safe as the account that runs its wrap.
- It has had no independent audit.

## Measured results

On one Apple-silicon laptop, release build, loopback, fake upstream:

- A 1 KB request with a JSON answer: 0.05 ms direct, 0.13 ms through VEIL (median).
- A tool call: 0.18 ms (99th 0.34) with AgentShield off, 0.63 ms (99th 0.86) on,
  and 0.18 ms for a repeated allowed call with `cache_allow = "30s"`.

[docs/how-it-works.md](docs/how-it-works.md) has every failure mode and the test
for it, the streaming numbers and the fuzzers.

## Works with

- **[Wayne](https://github.com/Vasant18/Wayne)**, the agent runtime: point its
  model at VEIL (`ANTHROPIC_BASE_URL`) and its MCP servers behind `veil mcp wrap`.
- **[Rewind](https://github.com/Vasant18/Rewind)**, undo for agents: its hash
  chains can be anchored in the control plane, so a store rewritten behind its back
  is noticed.
- Any client of the Anthropic or OpenAI API (Ollama and other compatible servers
  are a route), and any MCP server over stdio or Streamable HTTP.

## Status and support

Version 0.1.1, an early release. Report a problem on GitHub, and a vulnerability
privately ([SECURITY.md](SECURITY.md)). [CHANGELOG.md](CHANGELOG.md),
[CONTRIBUTING.md](CONTRIBUTING.md), [RUNNING.md](RUNNING.md) (every port the
scripts use). [`learn/`](learn) is the whole idea in one file. MIT.

Docs: [how it works](docs/how-it-works.md), [AgentShield](docs/agentshield.md), [deploy](docs/deploy.md), [configure](docs/configure.md), [operate](docs/operate.md).
