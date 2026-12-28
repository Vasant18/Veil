# Changelog

## 0.1.2

**AgentShield**
- A data plane can require a person for a call: `require_approval` on
  `POST /v1/plane/authorize` turns an allow into an ask (step `plane-ask`). It
  cannot loosen a decision, and the decision log records it.
- A call over 32 KiB can be approved. The approver reads it in pages
  (`veilctl approvals ID -page N`) and approves the SHA-256 of the whole text
  (`veilctl approve ID -sha256 HASH`), only after every page was served to them.
  The text is stored sealed. The database gains its columns on first start.
- `veilcp -seal-key` names the sealing key, by default the issuer key's path
  with `.seal`. Back it up with the other keys.

**veilctl**
- `approvals` shows a short request's arguments in marked rows of at most 80
  columns, as it shows pages. Before, a long value could wrap into what looked
  like a line of `veilctl`'s own, such as the hash.
- Invisible and control characters from an agent or the control plane are shown
  as `\uXXXX` escapes in every command, not as `?` or as they were.
- Server fields that were printed without cleaning (status, decision, step,
  hash, plane name, policy note, dry run notes) can no longer start a line.
- No output is left for the terminal to wrap. `decisions list` puts a record's
  words under it, in marked rows, when they do not fit beside it.
- `audit`, `authz show` and `policy show` are marked on a terminal and keep
  their lines when saved or piped.
- `agent token` refuses a token that holds characters no token has.
- The approval view and every command escape printable characters that draw
  nothing (braille blank, tag characters, variation selectors and the like),
  not only a short list of known ones.

## 0.1.1

**Packaging**
- The data plane is built for every platform that has a control plane: `darwin/arm64`,
  `darwin/amd64`, `linux/arm64` and `linux/amd64`. Each release has a data plane
  tarball and a control plane tarball for each of the four, and `SHA256SUMS`.
- Release files are named `<name>-v<version>-<os>-<arch>.tar.gz`, for example
  `veil-v0.1.1-linux-amd64.tar.gz` and `veil-controlplane-v0.1.1-linux-amd64.tar.gz`,
  the same as the other products. Each unpacks into a directory of the same name.
- `make dist` builds all eight; `make dist-veil-darwin-amd64` and
  `make dist-veil-linux-amd64` build one data plane each.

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
