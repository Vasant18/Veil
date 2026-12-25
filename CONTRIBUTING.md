# Contributing

## Build and test

```sh
make build        # target/release/veil, bin/veilcp, bin/veilctl
make test         # cargo test + go test -race, no network or model key needed
make vet          # clippy -D warnings, go vet, gofmt
scripts/e2e-control.sh
scripts/e2e-agentshield.sh   # needs WAYNE next to this repository (see below)
scripts/attack.sh            # the attack suite; also needs WAYNE
```

Rust 1.89 or later, Go 1.27.4 or later. Tests are offline: a fake model API, a
fake MCP server and scripted models stand in for the real ones. [RUNNING.md](RUNNING.md)
lists the ports the scripts use; each script checks they are free first.

## Working with WAYNE

`assistant/` and `attack/` are separate Go modules that use
[WAYNE](https://github.com/Vasant18/Wayne), the agent runtime. Until they depend
on a tagged WAYNE release, clone it beside this repository so the relative
`replace` lines in their `go.mod` files resolve:

```
parent/
  veil/
  wayne/
```

The control plane (`controlplane/`) and the data plane do not need it.

## Changes

- A change to behaviour comes with a test that fails without it; for anything a
  hostile input can reach, a fuzz target or a case in the attack suite.
- Commit messages say what changed and why, in plain words.
- Keep comments to the non-obvious reason; the code says what it does.
