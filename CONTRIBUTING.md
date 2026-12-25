# Contributing

## Build and test

```sh
make build        # target/release/veil, bin/veilcp, bin/veilctl
make test         # cargo test + go test -race, no network or model key needed
make vet          # clippy -D warnings, go vet, gofmt
scripts/e2e-control.sh
scripts/e2e-agentshield.sh
scripts/attack.sh            # the attack suite
```

Rust 1.89 or later, Go 1.27.4 or later. Tests are offline: a fake model API, a
fake MCP server and scripted models stand in for the real ones. [RUNNING.md](RUNNING.md)
lists the ports the scripts use; each script checks they are free first.

## Working with WAYNE

`assistant/` and `attack/` are separate Go modules that use
[WAYNE](https://github.com/Vasant18/Wayne), the agent runtime, at its tagged
release (`v0.1.0`), which `go` downloads. To try a change in WAYNE against them,
clone WAYNE beside this repository and use a workspace (`go.work` is
git-ignored):

```sh
cd veil && go work init ./assistant ./attack ./controlplane ../wayne
```

The control plane (`controlplane/`) and the data plane do not use WAYNE.

## Changes

- A change to behaviour comes with a test that fails without it; for anything a
  hostile input can reach, a fuzz target or a case in the attack suite.
- Commit messages say what changed and why, in plain words.
- Keep comments to the non-obvious reason; the code says what it does.
