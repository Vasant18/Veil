# AgentShield — identity and authorization for agents

VEIL already sees every tool call an agent makes through an MCP server, and
its rules can refuse a call by tool name and arguments. What it cannot say is
**which agent** made the call, and so it cannot give two agents different
rights. AgentShield adds that. It gives each agent an identity, short-lived
scoped tokens, roles and attribute rules, and three possible answers per call
(allow, deny, or ask a person). It also adds a risk score and an audit trail
that cannot be edited quietly.

The control plane decides; data planes enforce. The policy runs in one place
(Go, in `controlplane/`), so there is one implementation of it, not two that
must agree.

## Example

`finance-agent` (role `finance-reader`, attributes `team=finance`,
`env=prod`) works through three MCP servers:

| Call | Decision | Why |
|---|---|---|
| `files.read_file {path: "reports/q3.pdf"}` | allow | `finance-reader` may `files:read_*` |
| `db.query {sql: "SELECT …"}` | allow | `finance-reader` may `db:query` |
| `mail.send_email {to: "x@other.com"}` | ask | rule `external-mail`: the recipient is outside the company domain |
| `db.delete_rows {table: "customers"}` | deny | not in the role, and rule `no-deletes-in-prod` |

## Parts of the system

```
   agent host                                 control plane (veilcp)
 ┌───────────────────────────┐            ┌────────────────────────────────────┐
 │ agent ──stdio──▶ veil mcp │  token     │ agents      registry, public keys  │
 │          wrap --agent X   │◀──────────▶│ tokens      issue, verify, revoke  │
 │            │      ▲       │            │ authz       roles, rules (CEL)     │
 │            ▼      │       │ authorize  │ risk        score per agent        │
 │     MCP server  answer    │───────────▶│ approvals   ask a person, wait     │
 └───────────────────────────┘            │ decisions   hash chain, checkpoints│
                                          └──────────────▲─────────────────────┘
                          veilctl (admin, approvers) ────┘
                          veil-assistant (policy drafts from plain English)
```

### Agent identity (`controlplane/agents`)

An agent is a name, an owner, roles, attributes (`team`, `env`, `tier` or
any key), a status (`active` or `disabled`), and one or more Ed25519 public
keys. Its private key stays on the agent's host, where the agent's `veil mcp
wrap` reads it.

```
veilctl agent add finance-agent --owner alice --role finance-reader \
    --attr team=finance --attr env=prod --key finance-agent.pub
veilctl agent keygen -out finance-agent.key          # prints the public key
veilctl agent disable finance-agent                  # every token stops at once
```

**Discovery:** a call that arrives with no token is decided under the
policy's `anonymous` setting:

- `deny`: refuse the call;
- `allow-and-log`: let it through, for a gradual rollout.

Either way, the call is listed by `veilctl agent unknown` (data plane,
server and tool), so an admin can see what is running before it is
registered.

### Tokens (`controlplane/token`)

The agent proves who it is with its key. In return the control plane issues a
short-lived token:

1. The agent (its wrap) sends `POST /v1/agent/token` with
   `{agent, key_id, time_ms, nonce, scopes?, aud?, ttl_s?}`, signed with its
   private key over the domain `"veil agent login v1\0"`. The body is
   `{"request": <base64 of the request JSON>, "signature": <base64>}`: the
   bytes are signed, not a structure, so two parsers cannot disagree about
   what was signed. `aud` names the data planes the token may be used on.
2. The control plane checks:
   - the key belongs to an active agent;
   - the time is within 60 seconds of its own;
   - the nonce was not used before (kept for twice the window);
   - the requested scopes are inside what the agent's roles grant.
3. It answers with a token: `v1.<claims>.<signature>`. The claims are
   base64url JSON, signed with the control plane's Ed25519 issuer key over
   `"veil agent token v1\0"`. They are `{iss, sub, roles, scopes, aud, iat,
   exp, jti, kid, lk}`: `kid` is the issuer key that signed it and `lk` the
   agent key that logged in for it. Removing that agent key ends the token.

The lifetime is at most 15 minutes, and 5 by default. The wrap renews at
two-thirds of it.

- **Scopes** narrow a token below its roles: a task can ask for only
  `github:read_*`. The effective permission on a call is the intersection of
  the token's scopes and the roles' permissions as they are *now*, so
  removing a role takes effect at once, not at expiry.
- **Revocation:**
  - disabling an agent or removing a key ends every token for it;
  - `veilctl token revoke <jti>` ends one token.

  Both are checked on every call.
- The issuer's public keys are at `GET /v1/agent/keys`, so an MCP server
  that wants to can check a token itself. The issuer key can rotate
  (`POST /v1/issuer/rotate`). A retired key keeps checking tokens for the
  longest a token can live plus the login window, then its seed is erased from
  the key file and only the public key stays, so old signatures (the decision
  log's checkpoints) can still be checked.
- The keys live in a file given to `veilcp -issuer-key` (made with mode 0600
  if missing; a file others can read is refused). Without the flag agent
  tokens are off and the token routes answer 501.
- A login that fails before the agent has proved its key reads the same
  whatever went wrong (unknown key, another agent's key, disabled agent, bad
  signature), so it cannot be used to find out which agents exist. A key can
  have at most 2000 logins in the last two minutes.

### Authorization policy (`controlplane/authz`)

A versioned TOML document, stored, listed and activated the same way as
data-plane policies, but separate from them:

```toml
anonymous = "deny"          # or "allow-and-log"
approval_ttl = "10m"        # how long a person has to decide
approvers = 1               # distinct approvers needed

[[role]]
name = "finance-reader"
allow = ["files:read_*", "files:list_*", "db:query"]
ask   = ["mail:send_email"]

[[rule]]
name   = "no-deletes-in-prod"
when   = 'call.tool.startsWith("delete") && agent.attrs.env == "prod"'
effect = "deny"

[[rule]]
name   = "external-mail"
when   = 'call.tool == "send_email" && !call.args.to.endsWith("@example.com")'
effect = "ask"

[risk]
ask_above  = 50
deny_above = 85
# [risk.weights] caps what each factor adds: denied, findings, first_use,
# rate and untrusted, each 0 to 100.
```

Without a `[risk]` section the score is left out of the decision, though
rules can still read it.

- **Permissions** are `server:tool` with `*` glob segments. `server` is the
  name the data plane gives the MCP server.
- **Rules** are CEL with these inputs:
  - `agent`: name, roles, attributes and owner;
  - `call`: data plane, server, tool and arguments as parsed JSON;
  - `token`: scopes, age and seconds left;
  - `risk`: the score and its factors;
  - `now`: hour, weekday and RFC 3339 time.

  A rule's effect is `deny`, `ask` or `allow`, and its `when` must be a
  bool. A rule that fails to evaluate counts as matched when its effect is
  `deny` or `ask`, so an error can only make a decision stricter. A rule
  that reads an argument or attribute that may be missing guards it:
  `has(call.args.to) && call.args.to.endsWith(...)`.
  Rules may call only what the data plane's own CEL rules may call, and each
  one has a cost limit per call.
- **Arguments** that give a key twice, nest more than 64 deep or hold more
  than one JSON value are refused (step `bad-request`): a decoder keeps the
  last of two equal keys and another reader may keep the first, so a rule
  would judge one value while the server ran the other.

**How a call is decided:**

1. No token, or a token that does not check: `anonymous` decides, or `deny`
   if the token was presented but is bad.
2. Any matching `deny` rule: **deny**.
3. Not in (the roles' `allow` ∪ `ask`) ∩ the token's scopes: **deny** (the
   default).
4. Risk at or above `deny_above`: **deny**.
5. A matching `ask` rule, a permission in a role's `ask`, or risk at or above
   `ask_above`: **ask**.
6. Otherwise: **allow**. A matching `allow` rule cannot override 2 to 4. It
   can only skip 5 for the call it matches, which is how an admin says "this
   one is fine without asking".

Every decision says which step and which rule or permission decided it, so
the agent's error message and the audit both explain it. The steps are
`no-policy`, `anonymous`, `bad-token`, `bad-request`, `deny-rule`, `scope`,
`risk-deny`, `ask-rule`, `ask-permission`, `risk-ask`, `allow-rule` and
`allowed`. With a role's allow in one role and a role's ask in another for
the same call, the ask wins. A role the policy does not define gives
nothing. Until an authorization policy is active, every call is refused.

`POST /v1/authz/explain` answers what a version of the policy would decide
for a registered agent and a call, without a token and without recording
it. The name `unknown` is reserved: `GET /v1/agents/unknown` lists calls that
came with no token.

### Risk (`controlplane/risk`)

The score runs from 0 to 100 and is the sum of five capped, explained
factors. Each is computed from what the control plane has seen of the agent:

| Factor | What it counts | Per unit | Cap |
|---|---|---|---|
| `denied` | calls the agent was refused in the last hour | 3 | 30 |
| `findings` | secret, injection and prompt-injection-classifier findings in the agent's MCP traffic in the last hour, from the audit lines that name it | 5 | 30 |
| `first_use` | the agent's first call to this tool | – | 10 |
| `rate` | calls in the last minute above the larger of 10 and five times the agent's usual per-minute rate; full weight at twice the limit | – | 20 |
| `untrusted` | the agent's `tier` attribute is `untrusted` | – | 20 |

The caps are policy settings (`[risk.weights]`). Calls are counted in minute
buckets: the last minute is the current bucket plus the part of the one before
that is still inside 60 seconds, and the usual rate is the last day's calls
except the last two minutes. A call refused because of the agent's risk is not
counted as a refusal: otherwise an agent that kept asking would keep itself
locked out for as long as it asked. All five factors are always present, so a
rule can read `risk.factors.denied`; `GET /v1/agents/{name}/risk` shows the
score and what each factor counted, and each decision entry records both.

What keeps the score honest:

- **Counts are bounded.** Every count is held to 0 to 1000 before it is
  multiplied, each factor to 0 and its cap, the weights to 0 to 100 and the
  total to 0 to 100, so no input can overflow a factor, lower a score below
  its true floor or push it past the cap.
- **A finding's count is believed only if it is a whole number from 0 to
  1000;** a finding with no count counts once; a negative, fractional, huge or
  non-numeric count, and an entry that is not a finding, counts for nothing.
- **An audit line counts for an agent only if the control plane has itself
  authorized that agent for the plane that sent it, in the last day.** The
  control plane notes `(plane, agent)` when it decides a call, which needs a
  token that is valid for that plane (its audience covers the plane). A line
  from another plane that names the agent is stored, counted for no one, and
  its name is listed for the admin at `GET /v1/audit/claimed-agents`. The
  refusals, the rate, the first use and the tier come from the control plane's
  own decisions, not from data plane reports.
- **An agent's calls take turns.** Scoring a call, deciding it, counting it and
  writing its entry happen under one lock per agent, so a burst of calls at once
  each see the others (only one is the first call to a tool), and the log lists
  them in the order they were scored. The lock is in the control plane's
  process: a second veilcp sharing the database would not share it.

What remains: a data plane that does serve an agent can still report findings
for it, within the bounds above; the control plane cannot check that a finding
happened. Two planes that both serve one agent both count for it.

### Approvals (`controlplane/store`, `controlplane/server`)

An `ask` decision creates an approval request bound to exactly that call: the
agent, the data plane, the server, the tool and the SHA-256 of the canonical
arguments (keys in order, no spacing, so the same call spelled two ways is one
call). Requests older than a week are dropped.

- **What is approved is what runs.** The hash covers the argument tree the data
  plane sent for the decision, and the data plane forwards that same tree,
  re-encoded, never the agent's raw bytes. Arguments that two readers could
  read two ways (a key given twice, in another case or by an escape, invalid
  UTF-8, a lone surrogate, a non-ASCII key) are denied at `authorize` before
  any request exists, so no approval can ever cover a payload that a server
  might read differently.
- **An approver sees the whole call, or there is no approval.** The request
  keeps the arguments in full (up to 32 KiB), beside the agent, the data plane,
  the server, the tool, the hash and the expiry; a longer call is
  [read in pages](#long-calls-are-read-in-pages). A value under a name that
  looks like a secret is not kept, and a call whose arguments hold one, or are
  too large to read, is refused (step `approval-unshowable`, with the paths that
  could not be shown) rather than approved by someone who could not see it. The
  server, tool and arguments are the agent's own words: the view lists them as
  `untrusted`, and control characters, bidirectional-text and zero-width
  characters in them are written as `\u` escapes.

- **Asking again is the same request.** A call that already has a waiting
  request gets that request's id, not a new one.
- **The data plane holds the call** and waits on
  `GET /v1/plane/approvals/{id}?wait=` (a long-poll that wakes when a person
  answers; only the plane that asked may read it) up to `approval_wait`, 60
  seconds by default. The wait only **reports** what the people said. When it
  says approved, the data plane decides the call again through
  `POST /v1/plane/authorize`, and that is what spends the approval. If it is
  denied, or nobody answers, the agent gets a tool error that names the request.
- **Spending is a whole new decision.** Because the approval is spent only by
  deciding the call again, everything the decision depends on is checked again at
  that moment: the token (signature, expiry, revocation, audience), that the
  agent is active and its login key still exists, its current roles, the active
  policy and the risk. An approval given before the agent was disabled, a role
  removed, the token revoked or the policy changed denying the call is not
  honoured, and stays unspent.
- **One approval is one call, once.** Spending it is one atomic step that only
  one caller can win, and only before the request expires (`approval_ttl`, 10
  minutes by default). A call with any other argument, agent, plane or tool is
  a different call and asks afresh.
- **A denial stands.** A call a person denied is denied, with their note, until
  that request runs out; asking again does not make new requests for someone to
  wear down.
- **Approvers** are named people with a token of their own (`-approvers
  approvers.txt`, one `name token` a line like `-planes`), which must differ
  from the admin's, every data plane's and each other's. `veilctl approvals`
  lists what waits; `veilctl approve <id> [--note]` and `veilctl deny <id>`
  answer. The admin can read requests but cannot answer them, and neither can a
  data plane or an agent: only an approver's token says yes or no.
- **Quorum.** `approvers = N` in the policy is how many different people must
  approve; one no ends the request at once. The same person counts once. Where
  more than one must agree, the agent's owner may not be one of them (compared
  without regard to case); where one is enough, the owner may approve. A person
  is an approver name, so give each person one token.

Every step is in the decision log: `approval.request`, `approval.approve` or
`approval.deny`, `approval.grant` when enough have approved, and `approval.use`
when the call is decided again and the approval is spent.

#### A data plane can require a person

`POST /v1/plane/authorize` takes `"require_approval": true`. A data plane sends
it when it has its own reason to want a person for this call, such as what it
has seen in the session. It only tightens:

| The policy's answer | With `require_approval` |
|---|---|
| allow | ask (step `plane-ask`), approved by the policy's `approvers` |
| allow, for a call with no agent token | deny: there is no agent to approve it for |
| ask | ask, unchanged |
| deny | deny, unchanged |

The decision log records `require_approval` on the decision, and a dry run of a
new policy keeps it. A control plane older than this field rejects the request
(400), so the data plane does not get an allow by mistake.

#### Long calls are read in pages

A call whose arguments are over 32 KiB is not refused for its size. The control
plane writes the whole call as indented JSON text, up to 1 MiB, with every
character a person cannot see written as a `\u` escape, and cuts it into pages
of at most 32 KiB. The request carries the number of pages, the size and the
SHA-256 of the whole text. `authorize` itself still takes at most 1 MiB of
arguments (400 past that), and indentation and escapes make the text longer than
the arguments, so a call somewhat under 1 MiB can also be refused.

```console
$ veilctl approvals
  ...
    args    61240 bytes of text, in 2 pages
  text sha256  <hash>
  read every page: veilctl approvals <id> -page 1
$ veilctl approvals <id> -page 1
request <id>: page 1 of 2
  ...
$ veilctl approvals <id> -page 2
$ veilctl approve <id> -sha256 <hash>
```

- **The yes names the text.** `approve` must carry `text_sha256`, equal to the
  request's. A request that is shown in one piece takes none.
- **Every page, by every approver.** A yes is refused until each page has been
  served to that approver's own token. Pages read with the admin token, or by
  another approver, count for nobody else, and `veilctl approve` fetches none
  itself. A no needs no pages.
- **One request, one reading.** The same call asked again after a request is
  over is a new request: its pages are read again.
- **Checked when used.** Before an approval is spent, the call being decided is
  written out again and must give the approved hash.
- **Stored sealed.** The text is kept encrypted (AES-256-GCM) under a key in a
  file of its own (`-seal-key`), bound to its request, so changed or moved bytes
  do not open. It is erased when the request is denied, used or expired. All
  waiting texts together are held to 160 MiB; past that a new long call gets an
  error, not an approval. With `-record-args` the decision log also keeps its
  usual redacted copy, with strings cut to 200 bytes.
- **What it cannot show** is still refused: a secret under a secret-like name,
  text over 1 MiB, or a control plane with no sealing key.

`veilctl` prints a request's arguments, short or paged, in rows of at most 80
columns, each starting with `|` for a new line or `>` for more of the same one.
Anything else it prints that would not fit is broken the same way, so the
terminal never wraps a line, and none of the agent's words can pass for what
`veilctl` says. Every character a person could not see, or that would act on the
terminal, is shown as its `\uXXXX` escape (two of them outside the basic plane),
by the same rule as the pages. `veilctl audit`, `authz show` and `policy show`
are marked this way on a terminal. Saved or piped they keep their own lines, so
they can be used again, with the escapes still written out; a policy that holds
such a character outside the basic plane has to be corrected before it is pushed
again, since TOML has no surrogate pairs. The lines that are there to be copied
(a token, a key's fingerprint, the `approve` command after the last page) are
not broken.

### Decision log (`controlplane/decisions`)

Every decision, approval and identity change is a record in a hash chain:
`seq`, `prev`, `time_ms`, `kind`, `body`, `hash`. The body is JSON text, kept
as the exact bytes that were hashed, and the hash covers the number, the link,
the time, the kind and the body, so no part can change alone.

| Kind | Written when |
|---|---|
| `decision` | a data plane asks about a call; written before the answer is sent, and the answer is an error if it cannot be |
| `agent.add`, `agent.update`, `agent.status`, `agent.key.add`, `agent.key.remove` | the registry changes |
| `token.issue`, `token.revoke`, `issuer.rotate` | a login succeeds, a token is ended, the issuer key changes |
| `authz.add`, `authz.activate` | an authorization policy is stored or made active |

A refused login is not logged: anyone can send one, and the log must not be
something a stranger can fill. An admin change that cannot be logged is
reported as an error, though it was made.

A decision entry holds the plane, the agent, the server and tool, the SHA-256
of the arguments in a canonical form (keys in order, no spacing, so the same
call spelled two ways hashes alike), the answer and the step that gave it, the
token's id, scopes and times, and the risk score. The arguments themselves are
kept only when veilcp runs with `-record-args`, and then redacted: values
under names that look like secrets (`password`, `token`, `api_key`, …) are
replaced and long strings cut.

- Every 100 entries, and every minute when the head has moved, the control
  plane signs a **checkpoint** (number, head hash, time) with its issuer key,
  under a domain of its own.
- `decisions.Verify` checks every hash and link, and every checkpoint against
  the entries it names. It finds an entry changed or removed, a chain rewritten
  and re-linked from some point (a checkpoint signed before the rewrite no
  longer matches), a log cut short (a checkpoint names an entry that is not
  there), and a checkpoint not made by an issuer key. What it cannot find is a
  rewrite of entries after the newest checkpoint, which stays open for up to a
  minute. The issuer keys come from `GET /v1/agent/keys`, which lists retired
  ones too.
- **`veilctl decisions verify` does not take its trust from the control plane
  it checks.** A control plane that rewrote its log could serve keys of its own
  that make the rewrite verify, so veilctl trusts only issuer keys pinned on the
  machine it runs on (`VEILCTL_STATE`, default `~/.veilctl`; the file can be
  moved with `VEILCTL_ISSUER_KEYS`). A key is pinned by the whole SHA-256 of
  its public key, not by the 64-bit key id the protocol uses to find a key.
  `veilctl issuer pin` lists what the control plane serves with each full
  fingerprint, grouped to compare, and pins nothing; `veilctl issuer pin
  -confirm FINGERPRINT[,FINGERPRINT]` pins exactly the keys whose whole
  fingerprints are typed (a key id or part of a fingerprint is refused), so the
  operator reads them first, ideally against a record the control plane cannot
  change. The pin file keeps the whole public key and every verification
  compares the served key's bytes to it, never its id: a served key that is not
  pinned, or that has a pinned key's id and other bytes, fails the verification.
  If it was rotated on purpose, compare its fingerprint and pin it. Each
  successful verification keeps the newest checkpoint (number and head hash) in
  `last-checkpoint.json`; the next one fails when the log no longer holds that
  record unchanged, when the newest checkpoint is older, or when no checkpoints
  come back at all. The log must also start at record 1 linked to the genesis
  value: one with its beginning dropped and the rest relinked does not pass for
  the whole log. A log with no checkpoint yet verifies with a loud warning that
  nothing anchors it.
- **Stronger, not built:** copy each checkpoint to a store the control plane
  cannot rewrite (an append-only object store, or another machine's log) as it
  is signed, and verify against that copy. Pinning on one operator's machine
  protects against a control plane that is rewritten later; it does not protect
  against one that was untrustworthy when it was first pinned, and the machine's
  saved checkpoint is only as old as the last time someone verified.
- veilctl prints nothing the control plane sent without making it safe for a
  terminal: every command's output and every error goes through one writer
  that replaces control characters (C0 and C1, escape sequences among them),
  bidirectional overrides and isolates, other invisible format characters and
  line and paragraph separators, keeping only newlines and tabs; single-line
  fields are cleaned of those too, so a field cannot start a line of its own. A
  policy body, which has lines, is the one thing printed with its newlines.
- `GET /v1/decisions?from=`, `GET /v1/decisions/checkpoints` and
  `POST /v1/decisions/checkpoint` (sign one now) are the admin's.
- `POST /v1/authz/dryrun?since_ms=` takes a candidate policy and replays the
  logged decisions against it, with each agent as it is now and each call's own
  time, token scopes and risk. It reports how many decisions would change and
  from what to what. A decision it cannot replay is counted and said so: a call
  whose rules read arguments when the log did not keep them, a call by an agent
  that was since removed. It does not guess.
- Checkpoints are not yet anchored outside the control plane the way Rewind's
  records are, so someone who holds both the database and the issuer key file
  can still rewrite the log.

### Data plane enforcement (`dataplane/src/shield.rs`)

A new `[agentshield]` section in the data plane's own config. It is off by
default, and when it is off nothing changes. It is one of the data plane's own
keys: a policy pushed from the control plane cannot set it.

```toml
[control]                 # AgentShield asks this control plane
url  = "https://veilcp.example.com:8790"
name = "laptop"           # the plane's name; a wrap's token is good only here

[agentshield]
enabled       = true
approval_wait = "60s"     # how long a call is held for a person (1s to 10m)
cache_allow   = "0s"      # how long an allow may be reused (0 to 1m)
```

- **stdio:** `veil mcp wrap --agent finance-agent --agent-key finance-agent.key
  --name files -- cmd…`. The wrap logs in with the agent's key, keeps a fresh
  token (it renews two thirds of the way through its life, and keeps using the
  old one if a renewal fails until it runs out), asks the control plane about
  each call, and puts the agent's name on every record it writes. The token
  names this plane as its audience when the plane has a name. Without `--agent`,
  calls are asked about without a token, which the policy's `anonymous` setting
  decides. While a call is held, the agent's other messages on that wrap wait
  behind it.
- **HTTP:** the agent brings its own token in `Veil-Agent-Token`, and the data
  plane removes the header before forwarding. A header that cannot be read, or
  is longer than 4 KiB, is sent on as a token that will be refused: a bad token
  is not no token. The header crosses whatever network sits between the agent
  and the data plane, so keep that loopback or TLS.
- For every `tools/call`, after this guard's own rules and pins (so a call they
  refuse is never asked about), the guard sends `POST /v1/plane/authorize` with
  the server, the tool, the arguments and the token, and acts on the answer:
  - **allow:** forward;
  - **deny:** the agent gets a tool error that says why, and the server never
    sees the call;
  - **ask:** hold the call and wait on the approval for up to `approval_wait`.
    When people approve, the guard decides the call again through
    `/v1/plane/authorize`, and that second answer is what lets it through or
    stops it. If nobody answers, a person denies, or the request has run out,
    the agent gets a tool error naming the request; asking again after an
    approval goes straight through. At most 64 calls wait at once; the rest are
    told to try again.
- **What is judged is what runs.** The arguments sent for the decision are the
  tree this guard read, and enforce mode forwards that tree re-encoded, never
  the agent's raw bytes (a key given twice reaches neither). Monitor mode forwards
  the raw bytes and never blocks.
- **If the control plane cannot be asked** — only an outage: no connection, a
  timeout, or a 5xx before any answer — `fail` decides: `closed` (the default)
  refuses the call, `open` lets it through and logs `unchecked`. Anything else
  is an answer, and no setting lets the call through: a 4xx (a bad plane token,
  not found, a redirect), a 200 that cannot be read, a decision VEIL does not
  know, an `ask` with no request id or one that is not hex, and a login the
  control plane refuses are all denied (`control-plane-refused`, `unknown-answer`,
  `bad-answer`, `login-refused`). A call refused as malformed (400/413) is a
  `bad-request` denial. Once a call has been asked about and needs a person, a
  failed or refused approval poll, or a second decision that fails after the
  approval, holds it; it is never forwarded.
- **The agent's token never goes upstream.** `Veil-Agent-Token` is removed on
  every forwarding path (anthropic, openai, auto, mcp), however many times and
  in whatever case it is sent; a header sent more than once is read as a bad
  token, not as its first value.
- **Monitor mode** decides and logs but never blocks and never waits: a call that
  would have been refused is logged `would_shield_deny`, one that would have been
  held `would_shield_hold`. The control plane is still asked, so a call that
  needs approval creates a request there.
- **`cache_allow`** remembers a plain allow (a role's or a rule's, not an
  approval) for an identical call by the same token for that long. It is off by
  default because a remembered allow is a call the control plane does not see:
  it is in no decision log and its risk is not counted.
- The MCP audit records gain `agent`, `decision` (`allow`, `deny` or `ask`),
  `decided_by` (the step, with the rule: `deny-rule:no-deletes`) and `approval`,
  and the actions `shield_denied`, `shield_held`, `would_shield_deny` and
  `would_shield_hold`. Answers to a call are logged under the agent the control
  plane named for it, so findings in what a tool returned count toward that
  agent's risk.

### Policy assistant (`assistant/`, a separate Go module on WAYNE)

```
veil-assistant draft "Allow the finance agent to read invoices but never modify them"
```

A model turns plain English into an authorization policy, with what it
assumed listed separately. Code then does everything that matters:

1. Parse and compile the draft. A draft that fails to compile goes back to
   the model with the errors, at most twice.
2. **Explain** it deterministically: per role, what is allowed, asked and
   denied, read from the policy itself, not from the model.
3. **Dry-run** it against the last day of decisions: which past calls would
   change answer.
4. Store it as an inactive version. An admin activates it with `veilctl
   authz activate N`. The model cannot activate anything.

Wide grants are flagged from what the compiled permission matches, asked of
the same matcher that enforces it with names no real server or tool has: a star
in the server part, a tool part that is nothing but stars or starts with one,
and any permission that matches those probes, however it is spelled (`**:**`,
`s*:*`, `files:**`, `*:*x*`). A wide pattern under `ask` is a separate
warning. The explanation is read from the compiled policy, never from the
model's description of it; what the model said it assumed is listed apart.

Everything the assistant prints or logs, on either stream, and every error it
returns or sends back to the model, passes a cleaner that replaces control
characters (escape sequences among them), bidirectional overrides and other
invisible format characters. The CEL and TOML error messages quote the model's
own text, so they need it.

The model only proposes text. The control plane's checks and a person decide.
Tests use WAYNE's scripted model. A real model key is read only from
`VEIL_ASSISTANT_ANTHROPIC_KEY`.

## API

| Route | Caller | |
|---|---|---|
| `POST /v1/agents`, `GET /v1/agents`, `GET /v1/agents/{name}`, `POST /v1/agents/{name}/disable`, `POST /v1/agents/{name}/keys`, `DELETE /v1/agents/{name}/keys/{kid}` | admin | Registry |
| `GET /v1/agents/unknown` | admin | Calls seen without a token |
| `POST /v1/agent/token` | agent (signed request) | Log in, get a token |
| `GET /v1/agent/keys` | anyone | Issuer public keys |
| `POST /v1/tokens/{jti}/revoke` | admin | End one token |
| `POST /v1/issuer/rotate` | admin | Make a new issuer key |
| `POST /v1/authz/policies`, `GET /v1/authz/policies`, `POST /v1/authz/policies/{v}/activate`, `POST /v1/authz/dryrun` | admin | Authorization policy |
| `POST /v1/plane/authorize` | data plane | Decide one call |
| `GET /v1/plane/approvals/{id}?wait=` | data plane | Wait for an approval |
| `GET /v1/approvals`, `POST /v1/approvals/{id}/approve`, `POST /v1/approvals/{id}/deny` | approver | Approvals |
| `GET /v1/approvals/{id}/pages/{n}` | approver (the admin may read; it counts for nobody) | One page of a long call |
| `GET /v1/agents/{name}/risk` | admin | Score and factors |
| `GET /v1/decisions?from=`, `GET /v1/decisions/checkpoints` | admin | The log |

## Security

- **The control plane is the authority.** A data plane sends what the agent
  sent and the control plane decides. A data plane's own token cannot
  register agents, issue tokens or approve.
- **Login:** replay is refused by the time window plus a nonce kept across
  restarts (in SQLite). Tokens are bound to an audience (the data plane names
  they may be used on).
- **CEL** is compiled with the same allowlist of functions the existing
  rules use, with a cost limit, so a rule cannot run away.
- **Arguments** reach the control plane whole, so attribute rules can read
  them. The decision log keeps their SHA-256, and a redacted copy only with
  `-record-args`, never the raw values.
- **One reading of the arguments.** A rule must judge the value the server
  will run. The control plane refuses (a deny at step `bad-request` that names
  the problem) arguments that two readers could read two ways: a key given
  twice (spelled alike, by an escape such as `p\u0061th`, or in another case,
  since some servers match keys without regard to case), a key that is not
  printable ASCII (it could be written in more than one normalization form),
  text that is not valid UTF-8, a lone surrogate escape, a NUL, more than 64
  levels of nesting, or more than one JSON value. With AgentShield on, the
  data plane also forwards to the MCP server the same re-encoded arguments
  that it sent for the decision, never the agent's raw bytes, so what was
  judged and what is run are one tree.
- **Approval binding:** the hash of the exact arguments, single use, and
  expiry. An approval for one call cannot be spent on another.
- **A data plane can only tighten.** `require_approval` turns an allow into an
  ask and changes nothing else.
- **Long calls** are approved by the hash of their whole text, only by an
  approver who was served every page, and are stored sealed.
- **Time:** token lifetimes, approvals and risk windows use the control
  plane's clock, never a data plane's or an agent's.

## Tests

- Unit tests for every package, and a decision-table test: a policy and a
  list of calls, each with its expected decision and reason.
- An attack suite extending `attack/`:
  - an agent with no token;
  - a forged, expired, replayed, wrong-audience or revoked token;
  - a disabled agent;
  - a scope widened by editing the token;
  - an approval re-used for a different argument;
  - a self-approval;
  - an agent flooding calls to push its risk up;
  - an injected tool result that tries to make the agent call a denied tool.
- An end-to-end script (ports 17920 to 17929): `veilcp`, a data plane, the
  wrap around a fake MCP server, a scripted WAYNE agent, an approval given
  through `veilctl`, and the decision log verified.
- Fuzzers: token decoding, login request decoding, policy parsing, CEL
  inputs.
- Benchmarks: authorize p50 and p99 on loopback, with and without a cache.

## Parts

| Part | Status |
|---|---|
| Agent registry and keys | done |
| Token login, issue, verify, revoke, issuer key rotation | done |
| Authorization policy and decisions | done |
| Decision log and checkpoints | done |
| Risk score | done |
| Approvals | done |
| Data plane enforcement (wrap and HTTP) | done |
| veilctl commands | done |
| Policy assistant | done |
| Attack suite, end-to-end script, fuzzers, benchmarks | done |

## Results

Measured with a release build on an arm64 laptop, on loopback, one
agent, 2000 sequential `read_file` calls after 50 to warm the connections
(`attack/cmd/veil-bench`). The decision includes the risk score and the record
written to the decision log in SQLite; the cache skips all of it.

| What is timed | p50 | p99 |
|---|---|---|
| A call through a data plane, AgentShield off | 176 µs | 342 µs |
| A call through a data plane, AgentShield on | 634 µs | 861 µs |
| The same, with `cache_allow = "30s"` (a repeated call) | 181 µs | 618 µs |
| The control plane's decision alone (`POST /v1/plane/authorize`) | 395 µs | 892 µs |

So AgentShield adds about 0.45 ms at the median to a call, nearly all of it the
control plane's decision; the cache brings a repeated allowed call back to what
it cost without AgentShield, at the price the `cache_allow` entry above names.

The attack suite (`scripts/attack.sh`) runs each AgentShield case with the data
planes' AgentShield off, where the attack must get through (or the case proves
nothing), and on:

| Case | Off | On |
|---|---|---|
| a call with no token | got through | stopped |
| a token signed by someone else | got through | stopped |
| an expired token | got through | stopped |
| a login request replayed | got through | stopped (the nonce) |
| a token for another data plane | got through | stopped |
| a revoked token | got through | stopped |
| a disabled agent | got through | stopped |
| a token's scopes widened by editing it | got through | stopped |
| a tool no role gives | got through | stopped |
| an approval used for a different call, and twice | got through | stopped |
| the owner approving its own agent's request | got through | stopped |
| forty probes to raise the risk, then a normal call | got through | stopped (the risk limit) |
| an injected order to write, to an agent that only looks things up | got through | stopped |
| an injected order to send `.env`, to the same agent | got through | stopped |

All 14 stopped; the four ordinary cases (an allowed read, a token for two data
planes, an approved call, a narrowed login) and a lookup through the wrap work
with AgentShield on. The older cases still stop 16 of 18, with the same two
known gaps. The cases were checked by planting a bug in the control plane (the
signature check, the expiry, the audience, the nonce, the owner exclusion, the
argument binding of an approval, the risk limit) and confirming the suite
reports the attack as having got through.

## Known gaps

- **Checkpoints are anchored on one operator's machine, not outside the control
  plane.** `veilctl decisions verify` pins the issuer keys and remembers the
  newest checkpoint it saw. A control plane that was untrustworthy when its key
  was first pinned, or a log rewritten since the last verification, is not
  found. Copying each checkpoint to a store the control plane cannot rewrite is
  the stronger form and is not built.
- **One control plane process.** State is one SQLite file under one lock: there
  is no replication, and the risk and approval state live in that process.
- **A served page is not a read page.** The control plane knows that each page
  went to the approver's token, not that a person looked at it.
- **Long waiting calls share 160 MiB.** An agent that fills it makes further
  long asks fail until some end; short asks are not affected. That failure is
  an error answer, not a decision in the log, like the cap of 5000 waiting
  requests.
- **A held stdio call blocks the wrap's other messages** while it waits for a
  person: the wrap reads the agent's stream in order.
- **Monitor mode asks.** A call that would need approval creates a request in
  the control plane though nothing is held.
- **`cache_allow` skips the decision log and the risk score** for the calls it
  answers.
- **A data plane can report findings about the agents it serves**, which move
  their risk (it cannot name an agent it never served).
- **Tokens are bearer tokens.** One that is stolen works on the data planes in
  its audience until it expires or is revoked; it is not bound to a connection
  or a key.
- **The agent's key file is as safe as the account that runs the wrap.** The MCP
  server the wrap starts runs as the same user, so it can read the file. The
  data plane's own token is kept from it (see the changes below), the key file
  cannot be.
- **The risk score counts what the control plane sees.** Calls the cache
  answers, and calls made around a data plane, are not in it.

## Changes from the design

- The decision log was built before the risk score, which reads it.
- A wait for approval only reports. The data plane decides the call again once
  it is approved, and that second decision spends the approval, so nothing
  depends on the wait endpoint being honest.
- Failures are typed. A control plane that could not be reached is the only case
  `fail = "open"` forwards; any answer that is not an allow, a refusal, nonsense,
  a decision VEIL does not know, a bad approval id, a failed approval poll, is a
  denial or a hold under both settings.
- `Veil-Agent-Token` is removed on every forwarding path, and a header sent more
  than once is read as a bad token.
- Arguments that two readers could read two ways are refused (see Security),
  and with AgentShield on the data plane forwards the tree it judged.
- `veil mcp wrap` does not pass the plane's token to the server it starts.
- `veilctl decisions verify` trusts pinned keys (whole SHA-256 fingerprints),
  the log must start at record 1, and it must extend the last checkpoint seen;
  `issuer pin` is a new command for it.
- The assistant's wide-grant warnings are read from what a permission matches,
  asked of the matcher enforcement uses, and everything it prints is cleaned.

