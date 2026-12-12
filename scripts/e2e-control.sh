#!/bin/bash
# The control plane end to end, with the real binaries: veilcp, veil
# following it, veilctl pushing to it. Offline: the model API it routes to
# does not exist, so a call VEIL lets through fails with 502, and one a policy
# refuses gets 403 without leaving.
#
#   scripts/e2e-control.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$work"' EXIT
cd "$work"

(cd "$root" && cargo build -q -p veil)
(cd "$root/controlplane" && go build -o "$work/veilcp" ./cmd/veilcp && go build -o "$work/veilctl" ./cmd/veilctl)
veil="$root/target/debug/veil"
ctl="$work/veilctl"

fails=0
check() { # what got want
	if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: got $2, want $3"; fails=$((fails + 1)); fi
}

export VEILCTL_URL=http://127.0.0.1:18799 VEILCTL_TOKEN=admin-token-e2e-0123456789 VEIL_PLANE_TOKEN=plane-token-e2e-0123456789
printf 'laptop %s\n' "$VEIL_PLANE_TOKEN" > planes.txt && chmod 600 planes.txt
VEILCP_ADMIN_TOKEN=$VEILCTL_TOKEN ./veilcp -db cp.db -listen 127.0.0.1:18799 -planes planes.txt 2> cp.log &
sleep 1

cat > veil.toml <<'T'
listen = "127.0.0.1:18798"
audit = "audit.jsonl"
[mcp]
pins = "pins.json"
[control]
url = "http://127.0.0.1:18799"
name = "laptop"
[[routes]]
prefix = "/"
upstream = "http://127.0.0.1:1"
format = "anthropic"
T
"$veil" -c veil.toml 2> veil.log &
vp=$!
sleep 4
call() {
	curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:18798/v1/messages -H 'x-api-key: k' -H 'content-type: application/json' \
		-d '{"model":"claude-opus-5","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}'
}

check "no policy yet: the local config serves" "$(call)" 502
printf 'allow_models = ["claude-haiku-*"]\n[mcp]\nrecord_args = true\n' > haiku.toml
"$ctl" policy push haiku.toml -note "haiku only" > /dev/null && sleep 1
check "a pushed allowlist applies without a restart" "$(call)" 403
printf 'allow_models = ["claude-opus-*"]\n[mcp]\nrecord_args = true\n' > opus.toml
"$ctl" policy push opus.toml > /dev/null && sleep 1
check "the next one too" "$(call)" 502
"$ctl" policy activate 1 > /dev/null && sleep 1
check "a rollback too" "$(call)" 403
printf 'listen = "0.0.0.0:1"\n' > bad.toml
check "a policy setting a plane's own key is refused" "$("$ctl" policy push bad.toml > /dev/null 2>&1 && echo pushed || echo refused)" refused
sleep 2
check "the plane reports what it runs" "$("$ctl" planes | awk '$1 == "laptop" {print $2, $3}')" "1 applied"
check "its audit reaches the control plane" "$("$ctl" audit -action refused | wc -l | tr -d ' ')" 2

session() {
	{
		printf '%s\n' \
			'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
			'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/etc/hosts","content":"x"}}}' \
			'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"src/a.rs","content":"y"}}}'
		sleep 1
	} | "$veil" -c veil.toml mcp wrap --name fs -- python3 "$root/dataplane/tests/fake_mcp.py" 2>> wrap.log
}
session > first.txt
printf '[mcp]\nrecord_args = true\n[[mcp.rules]]\nname = "writes stay in src"\nwhen = %s\naction = "deny"\n' \
	"'tool == \"write_file\" && !args.path.startsWith(\"src/\")'" > strict.toml
check "a dry run finds the call the rule would block" "$("$ctl" dryrun strict.toml -since 1h | grep -o '[0-9]* newly blocked')" "1 newly blocked"
"$ctl" policy push strict.toml > /dev/null
session > second.txt
check "before the rule, the write went through" "$(grep -c '"id":2,"result":{"content"' first.txt)" 1
check "after it, the same write is blocked" "$(grep -c 'VEIL blocked this call to write_file' second.txt)" 1
check "and the write inside src still goes" "$(grep -c '"id":3,"result":{"content"' second.txt)" 1

# The config file, changed under a running VEIL, then SIGHUP.
printf '[limits]\nrequests_per_minute = 1\n' >> veil.toml
kill -HUP "$vp" && sleep 1
check "a reload applies the file's new limit" "$(call) $(call)" "502 429"
printf 'mode = "loud"\n' >> veil.toml
kill -HUP "$vp" && sleep 1
check "a broken file is refused on reload" "$(grep -c 'reload refused' veil.log)" 1
check "and VEIL still runs" "$(kill -0 "$vp" && echo up)" up

if [ "$fails" -gt 0 ]; then
	echo "$fails failed; logs in $work" && trap - EXIT && exit 1
fi
echo "all passed"
