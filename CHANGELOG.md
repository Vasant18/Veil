# Changelog

## 0.1.0

First public release.

**Data plane (`veil`)**
- An inline proxy for Anthropic- and OpenAI-format model APIs: secrets, personal data and unknown high-entropy keys found in requests and answers, streamed answers redacted as they arrive, per-key request and token limits, a model allowlist, a one-line JSON audit record per call.
- Monitor mode (forward everything, log what enforce would do) and enforce mode; `fail = "open" | "closed"` for what it cannot check.
- The MCP firewall, for stdio servers (`veil mcp wrap`) and HTTP servers (`format = "mcp"` routes): tool pinning with approval, CEL rules over tool and arguments, hidden-text removal, injection phrases, secrets in arguments and results.
- An optional prompt-injection classifier (`--features ml`).

**Control plane (`veilcp`, `veilctl`)**
- Versioned policies pushed to every data plane, audit collection, dry run of a policy against past traffic, and hash anchors for Rewind.

**AgentShield**
- Agent identity (registry, keys, signed login), short-lived scoped tokens, roles and CEL rules deciding allow, deny or ask, approvals bound to the exact call, a risk score, and a hash-chained decision log with signed checkpoints. Off by default.
- `veil-assistant`: drafts an authorization policy from plain English, never activates it.

**Packaging**
- `--version` on every binary, a Makefile (`build`, `test`, `vet`, `dist`, `docker`), a Dockerfile for the data plane and the control plane, a compose demo, and example configuration.
