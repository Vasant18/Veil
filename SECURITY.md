# Security

VEIL sits in the path of API keys and tool calls, so its own flaws matter.

## Reporting a vulnerability

Please report it privately, not in a public issue: on GitHub, open the
repository's **Security** tab and choose **Report a vulnerability**. Include the
version (`veil --version`), what you did and what you saw. This is a one-person
project: expect an answer within a few days, not hours.

## What is supported

The latest release. VEIL is an early release (0.x) and has not had an
independent audit. The [README](README.md) says what it does not cover; the
attack suite (`scripts/attack.sh`) and the fuzzers are the evidence for what it
does.

## Running it safely

- Keep the data plane on `127.0.0.1`, or put it behind something that
  authenticates callers: the requests it sees carry API keys.
- Run the control plane with TLS (`-tls-cert`, `-tls-key`) or on a private
  network, and keep the token files at mode 0600.
- AgentShield tokens are bearer tokens: they live a few minutes, but treat
  them as secrets while they do.
