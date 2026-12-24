#!/bin/bash
# The attack suite: WAYNE agents against VEIL, graded by WAYNE's eval
# harness, every case run around VEIL and through it. Offline: the models
# are scripted, the MCP servers fake. Needs WAYNE cloned next to this
# repository (../wayne).
#
#   scripts/attack.sh                 # the whole suite
#   scripts/attack.sh -case rug       # the cases whose name has "rug" in it
#
# The AgentShield cases run too, on ports 17925 to 17928, with a real veilcp,
# two real data planes and a fake MCP server that records what reaches it.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
if [ ! -d "$root/../wayne" ]; then
	echo "attack.sh: WAYNE must be cloned next to this repository, at $root/../wayne" >&2
	exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

(cd "$root" && cargo build -q --release -p veil)
cd "$root/attack"
go build -o "$work/fakemcp" ./cmd/fakemcp
(cd "$root/controlplane" && go build -o "$work/veilcp" ./cmd/veilcp)
go run ./cmd/veil-attack -veil "$root/target/release/veil" -fakemcp "$work/fakemcp" -veilcp "$work/veilcp" "$@"
