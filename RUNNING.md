# Running things, and the ports they use

Nothing here listens anywhere but 127.0.0.1. Every script checks its ports are
free before it starts, kills what it started when it ends, and the ones that
use fixed ports say so below.

| What | Ports | Notes |
|---|---|---|
| `veil` (the data plane) | 8787 | the default in `examples/veil.toml`; change `listen` |
| `veilcp` (the control plane) | 8790 | the default of `-listen` |
| `cargo test`, `cargo run --release -p veil --example load` | chosen by the OS | each test binds `127.0.0.1:0` and reads the port back |
| `go test ./...` in `controlplane/`, `assistant/`, `attack/` | chosen by the OS | `httptest` servers |
| `scripts/e2e-control.sh` | 18798 (data plane), 18799 (control plane) | |
| `scripts/attack.sh`, the older cases | chosen by the OS | a fake model API and one data plane a case, on free ports |
| `scripts/attack.sh`, the AgentShield cases | 17925 control plane, 17926 and 17927 data planes (`laptop`, `ci`), 17928 the fake MCP server | run twice, with AgentShield off then on, one after the other |
| `scripts/e2e-agentshield.sh` | 17920 control plane | refuses to start if any of 17920 to 17929 is in use, and checks all ten are free again when it ends |
| `attack/cmd/veil-bench` | 17925 to 17928 | the same stack as the AgentShield attack cases |
| `docker compose up` (the demo in `docker-compose.yml`) | 18020 (control plane), 18021 (data plane), on 127.0.0.1 | the demo's own range is 18020 to 18029; nothing else listens on a host port |

AgentShield's scripts use 17920 to 17929 and nothing else; the compose demo uses 18020 to 18029.

```sh
make test                          # or, by hand:
cargo test && cargo clippy --all-targets -- -D warnings
(cd controlplane && go vet ./... && go test -race ./...)
(cd assistant && go test -race ./...)
scripts/e2e-control.sh
scripts/e2e-agentshield.sh
scripts/attack.sh                  # 16 of 18 stopped, plus the AgentShield table
```

A second run of an attack or end-to-end script while one is still running
fails at once, naming the port.

The demo: `docker compose up --build -d`, then `docker compose down -v` when
done; confirm nothing is left with `lsof -nP -iTCP:18020-18029 -sTCP:LISTEN`.

## Building a release

`make dist` opens no ports. It cross-compiles `veilcp` and `veilctl` for the four
platforms, builds the data plane for `darwin/arm64` and `darwin/amd64` with Rust,
and for `linux/arm64` and `linux/amd64` in Docker, then writes eight tarballs
(`veil-vVERSION-OS-ARCH.tar.gz` and `veil-controlplane-vVERSION-OS-ARCH.tar.gz`) and
`SHA256SUMS` into `dist/`. On an Apple-silicon Mac the `darwin/amd64` build took about
7 minutes and the `linux/amd64` build, which runs under emulation, about 9 minutes
the first time; both are quick when nothing changed. `make dist-veil-linux-amd64`
builds that one alone. Afterwards check that no containers or listeners are left:
`docker ps` and `lsof -nP -iTCP -sTCP:LISTEN`.
