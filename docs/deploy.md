# Deploying VEIL

How to run VEIL for a team: what to install, three ways to lay it out, and the
files to look after. The [README](../README.md) has the five-minute demo; this is
the next step.

## What you run

| Program | What it is | Needs |
|---|---|---|
| `veil` | The data plane. A proxy in front of model APIs and MCP servers. One per place agents run | Nothing but a config file. About 4 MiB of memory idle |
| `veilcp` | The control plane. One per organisation. Holds policies, audit, agent identities and the decision log | A directory for its SQLite file and key. About 19 MiB idle |
| `veilctl` | The admin command line. Talks to `veilcp` | The admin token |
| `veil-assistant` | Optional. Drafts an AgentShield policy from plain English | A model key; never activates anything |

You do not need the control plane to try VEIL. A single `veil` with a config
file works alone; the control plane adds shared policy, central audit and
AgentShield.

**Platforms.** Each release has two tarballs for each of `darwin/arm64`,
`darwin/amd64`, `linux/arm64` and `linux/amd64`: `veil-vVERSION-OS-ARCH.tar.gz`
holds the data plane, and `veil-controlplane-vVERSION-OS-ARCH.tar.gz` holds `veilcp`
and `veilctl`, each with the licence, the changelog and the examples. `SHA256SUMS`
lists them all. Built with Rust 1.89 and Go 1.27.4. Windows is not built.

## Install

**A tarball** (here `linux/amd64`; check it against `SHA256SUMS` first):

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf veil-v0.1.2-linux-amd64.tar.gz
tar -xzf veil-controlplane-v0.1.2-linux-amd64.tar.gz
sudo install veil-v0.1.2-linux-amd64/veil \
  veil-controlplane-v0.1.2-linux-amd64/veilcp veil-controlplane-v0.1.2-linux-amd64/veilctl /usr/local/bin/
veil --version && veilcp --version && veilctl --version
```

The data plane alone is enough to try VEIL on one machine; the control plane
tarball is for a team.

**Docker.** `make docker` builds `veil:0.1.2` (65 MB) and `veilcp:0.1.2` (61 MB,
with `veilctl` inside). Both run as a non-root user on a distroless base.
`docker-compose.yml` is a working example of the two together:

```sh
docker compose up --build -d
```

**From source:** `make build` puts `target/release/veil`, `bin/veilcp` and
`bin/veilctl` in place. [CONTRIBUTING.md](../CONTRIBUTING.md) has the rest.

## Three layouts

### 1. One machine, one data plane

For one person or a trial. `veil` runs on the machine where the agents run, in
`monitor` mode first.

```sh
cp examples/veil.toml veil.toml        # monitor mode, Claude, OpenAI and Ollama routes
veil -c veil.toml --check              # what it will do
veil -c veil.toml
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 your-agent
```

Read `veil-audit.jsonl` for a few days. Findings marked `would_redact` are what
`enforce` will change. Then set `mode = "enforce"`.

A stdio MCP server goes behind VEIL by putting `veil -c veil.toml mcp wrap
--name NAME --` in front of its command in the agent's MCP configuration.

### 2. A team: one control plane, data planes where agents run

One `veilcp` on a small host or container; a `veil` on each CI runner, shared
dev box or office gateway. Policy is set once and every plane follows it.

1. Make a token for each plane and for the admin, at least 16 characters each,
   all different (`openssl rand -hex 24`).
2. Start `veilcp`:

   ```sh
   export VEILCP_ADMIN_TOKEN=...
   veilcp -listen 0.0.0.0:8790 -tls-cert cp.crt -tls-key cp.key \
          -db /var/lib/veilcp/veilcp.db -planes /etc/veilcp/planes.txt
   ```

   `planes.txt` is one line a plane: `ci-runners  <token>`.
3. On each plane, add to `veil.toml`:

   ```toml
   [control]
   url  = "https://veilcp.internal:8790"
   name = "ci-runners"
   ```

   and start it with `VEIL_PLANE_TOKEN=<its token>` in the environment.
4. From your machine: `export VEILCTL_URL=... VEILCTL_TOKEN=...`, then
   `veilctl policy check`, `veilctl dryrun`, `veilctl policy push`.

Put `veilcp` behind TLS (`-tls-cert`, `-tls-key`) or on a private network: it
holds the policy every plane obeys and the tokens that change it.

### 3. With AgentShield: every agent has an identity

Add to layout 2: start `veilcp` with `-issuer-key /var/lib/veilcp/issuer.key
-approvers /etc/veilcp/approvers.txt`, push an authorization policy (`veilctl
authz push`, see [`examples/authz-policy.toml`](../examples/authz-policy.toml)),
register each agent (`veilctl agent keygen`, `veilctl agent add`) and start its
MCP servers through `veil mcp wrap --agent NAME --agent-key FILE`. Turn it on in
each plane's `veil.toml` with `[agentshield] enabled = true`. [AgentShield](agentshield.md)
has the details.

## Where things live

| What | Where | Back it up? |
|---|---|---|
| Policies, audit, agent registry, decision log, approvals | `veilcp -db` (one SQLite file) | Yes, with the next row |
| The keys that sign agent tokens and checkpoints | `veilcp -issuer-key` | Yes. Losing it logs every agent out and breaks checking old checkpoints |
| The key that seals long calls waiting for approval | `veilcp -seal-key` (default: the issuer key's path with `.seal`) | Yes, as a secret, apart from the database. Without it waiting long calls cannot be read |
| Plane and approver tokens | `planes.txt`, `approvers.txt`, mode 0600 | Yes, as secrets |
| A data plane's audit | `audit` in `veil.toml` (a file, or `-` for standard output) | As your logging needs |
| Tool pins | `[mcp] pins` (default `~/.config/veil/pins.json`) | Yes: it is what you approved |
| An agent's login key | the agent's host, `--agent-key` | The agent can be given a new key |

Copy the SQLite file with `sqlite3 veilcp.db ".backup backup.db"` while it runs.

## Running it as a service

These unit files check out with `systemd-analyze verify` on Debian; they were
not run under a live systemd in this release. Make the users and directories
first: `useradd --system veil`, `useradd --system veilcp`.

```ini
# /etc/systemd/system/veil.service
[Unit]
Description=VEIL data plane
After=network-online.target
Wants=network-online.target

[Service]
User=veil
ExecStart=/usr/local/bin/veil -c /etc/veil/veil.toml
EnvironmentFile=-/etc/veil/veil.env
Restart=on-failure
RestartSec=2
StateDirectory=veil
LogsDirectory=veil
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```ini
# /etc/systemd/system/veilcp.service
[Unit]
Description=VEIL control plane
After=network-online.target
Wants=network-online.target

[Service]
User=veilcp
EnvironmentFile=/etc/veilcp/veilcp.env
ExecStart=/usr/local/bin/veilcp -listen 127.0.0.1:8790 \
  -db /var/lib/veilcp/veilcp.db -planes /etc/veilcp/planes.txt \
  -approvers /etc/veilcp/approvers.txt -issuer-key /var/lib/veilcp/issuer.key
Restart=on-failure
RestartSec=2
StateDirectory=veilcp
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

`veilcp.env` holds `VEILCP_ADMIN_TOKEN=...` (mode 0600, owned by root);
`veil.env` holds `VEIL_PLANE_TOKEN=...`. In `veil.toml`, set `audit =
"/var/log/veil/audit.jsonl"` and, for MCP routes, `[mcp] pins =
"/var/lib/veil/pins.json"`: `ProtectHome` hides the default.

## Upgrading

Back up `veilcp.db` and the issuer key. Stop the process, replace the binary,
start it. The control plane creates any tables it lacks when it opens the
database; it has no separate migration step, and 0.x releases make no promise
that a downgrade works. Upgrade data planes after the control plane: a plane
that cannot read a newer policy keeps running its last good one and reports the
error (`veilctl planes`).

## Sizing

Measured on one Apple-silicon laptop over loopback, with a fake upstream:

- Added latency through the data plane: 0.08 ms at the median for a 1 KB
  request, 2.3 ms for 200 KB, 6.0 ms for a 200 KB streamed answer.
- AgentShield adds about 0.4 ms to a tool call (0.6 ms against 0.2 ms), or
  nothing with `cache_allow` for a repeated call.

A model call takes hundreds of milliseconds to seconds, so the overhead is
small beside it. Nothing here has been load-tested on a server; with 16 clients at
once one data plane saturated the laptop it ran on. Run two behind a
load balancer if you need more, and remember limits are per process unless the
control plane shares them (it does not yet).

## What is not here yet

- A health endpoint on the data plane. Check that it listens, or request a path
  no route serves and expect a `404` JSON error.
- A control plane that runs as more than one process. There is one SQLite file.
- Packages (`.deb`, `.rpm`, Homebrew).
