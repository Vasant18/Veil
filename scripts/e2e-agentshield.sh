#!/bin/bash
# AgentShield end to end, with the real binaries: veilcp, `veil mcp wrap`
# around a fake MCP server, a scripted WAYNE agent that logs in with its own
# key, an approval given through veilctl while the call waits, a long call a
# data plane wants a person to read in pages, and the decision log verified
# against a pinned issuer key. Offline: the model is
# scripted. Ports 17920 to 17929 only (the control plane uses 17920); every
# process is killed on exit, and the script says whether anything was left.
#
#   scripts/e2e-agentshield.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
cp_port=17920
busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
for p in $(seq 17920 17929); do
	if busy "$p"; then echo "e2e-agentshield.sh: port $p is in use; this script needs 17920 to 17929" >&2; exit 1; fi
done
stop() {
	local pids
	pids=$(jobs -p) || true
	[ -n "$pids" ] && kill $pids 2>/dev/null || true
	wait 2>/dev/null || true
}
trap 'stop; rm -rf "$work"' EXIT
cd "$work"

(cd "$root" && cargo build -q --release -p veil)
(cd "$root/controlplane" && go build -o "$work/veilcp" ./cmd/veilcp && go build -o "$work/veilctl" ./cmd/veilctl)
(cd "$root/attack" && go build -o "$work/fakemcp" ./cmd/fakemcp && go build -o "$work/agent" ./cmd/veil-e2e-agent)
veil="$root/target/release/veil"

fails=0
check() { # what got want
	if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: got $2, want $3"; fails=$((fails + 1)); fi
}
has() { # what text needle
	if printf '%s' "$2" | grep -qF -- "$3"; then echo "ok    $1"; else echo "FAIL  $1: no \"$3\" in: $2"; fails=$((fails + 1)); fi
}
lacks() { # what text needle
	if printf '%s' "$2" | grep -qF -- "$3"; then echo "FAIL  $1: found \"$3\" in: $2"; fails=$((fails + 1)); else echo "ok    $1"; fi
}

export VEILCTL_URL=http://127.0.0.1:$cp_port VEILCTL_TOKEN=admin-token-e2e-0123456789
export VEILCTL_STATE="$work/state"
plane_token=plane-token-e2e-0123456789
carol_token=approver-carol-e2e-0123456789
printf 'laptop %s\n' "$plane_token" > planes.txt && chmod 600 planes.txt
printf 'carol %s\n' "$carol_token" > approvers.txt && chmod 600 approvers.txt
VEILCP_ADMIN_TOKEN=$VEILCTL_TOKEN ./veilcp -listen 127.0.0.1:$cp_port -db cp.db -planes planes.txt -approvers approvers.txt \
	-issuer-key issuer.key -record-args 2> cp.log &
for _ in $(seq 100); do busy $cp_port && break; sleep 0.1; done
busy $cp_port || { echo "veilcp did not start"; cat cp.log; exit 1; }

cat > policy.toml <<'T'
anonymous = "deny"

[[role]]
name = "researcher"
allow = ["srv:lookup"]
ask   = ["srv:send"]
T
./veilctl authz push policy.toml -activate -note e2e > /dev/null
./veilctl agent keygen -out research.key > /dev/null
./veilctl agent add research-agent -owner alice -role researcher -key research.key.pub > /dev/null

cat > veil.toml <<T
audit = "audit.jsonl"
[mcp]
pins = "pins.json"
[control]
url = "http://127.0.0.1:$cp_port"
name = "laptop"
audit = false
[agentshield]
enabled = true
approval_wait = "30s"
T

# The agent runs in the background: its third call waits for a person.
VEIL_PLANE_TOKEN=$plane_token ./agent -veil "$veil" -fakemcp ./fakemcp -config veil.toml -agent research-agent -key research.key -log mcp.jsonl > agent.out 2> agent.err &
agent=$!

# Someone answers the request while the call waits.
id=""
for _ in $(seq 150); do
	id=$(./veilctl approvals | awk '/^request / && !done {print $2; done=1}' | tr -d ':')
	[ -n "$id" ] && break
	sleep 0.2
done
[ -n "$id" ] || { echo "FAIL  no approval request appeared"; cat agent.out agent.err; exit 1; }
has "the request names the call" "$(./veilctl approvals)" "quarterly report ready"
out=$(VEILCTL_APPROVER_TOKEN=$carol_token ./veilctl approve "$id" -note e2e)
has "the approver approves" "$out" "is now approved"
wait $agent || { echo "FAIL  the agent failed"; cat agent.out agent.err; exit 1; }

echo "--- what the agent saw"
cat agent.out
lookup=$(sed -n 1p agent.out); write=$(sed -n 2p agent.out); send=$(sed -n 3p agent.out)
has "an allowed call goes through" "$lookup" "run cargo test"
has "a call the role does not give is refused" "$write" "VEIL denied this call"
has "the approved call goes through" "$send" '"error":false'
served=$(cat mcp.jsonl)
has "the server got the approved send" "$served" '"tool":"send"'
lacks "the server never got the refused write" "$served" '"tool":"write"'

# The decision log, checked here, against a key pinned here.
./veilctl decisions checkpoint > /dev/null
fp=$(./veilctl issuer pin | awk '/^  [0-9a-f]{16}  / && !done { $1=""; gsub(/ /,""); print; done=1 }')
./veilctl issuer pin -confirm "$fp" > /dev/null
log=$(./veilctl decisions list -from 1 -limit 100)
has "the allowed call is in the log" "$log" "research-agent  srv:lookup  allow"
has "the refused call is in the log" "$log" "research-agent  srv:write  deny"
has "the ask is in the log" "$log" "research-agent  srv:send  ask"
has "the approved call is in the log" "$log" "research-agent  srv:send  allow (approved)"
has "the log verifies" "$(./veilctl decisions verify)" "verify"
has "the risk score is readable" "$(./veilctl agent risk research-agent)" "of 100"

# A data plane asks for a person on a call the role allows, and the call is
# too long to show in one piece: it is read in pages and approved by its hash.
tok=$(./veilctl agent token -agent research-agent -key research.key 2> /dev/null)
{
	printf '{"server":"srv","tool":"lookup","require_approval":true,"token":"%s","args":{"query":"' "$tok"
	for _ in $(seq 2500); do printf 'a line of a long question\\n'; done
	printf 'the last words"}}'
} > long.json
authorize() {
	curl -sS -X POST "$VEILCTL_URL/v1/plane/authorize" -H "Authorization: Bearer $plane_token" --data-binary @long.json
}
a=$(authorize)
has "the data plane's ask turns an allow into an ask" "$a" '"decision":"ask"'
id=$(printf '%s' "$a" | sed -n 's/.*"approval":"\([0-9a-f]*\)".*/\1/p')
list=$(./veilctl approvals)
pages=$(printf '%s\n' "$list" | sed -n 's/.* in \([0-9]*\) pages$/\1/p')
hash=$(printf '%s\n' "$list" | sed -n 's/^  text sha256  \([0-9a-f]*\)$/\1/p')
has "a long call is listed in pages" "$list" "veilctl approvals $id -page 1"
out=$(VEILCTL_APPROVER_TOKEN=$carol_token ./veilctl approve "$id" -sha256 "$hash" 2>&1 || true)
has "it cannot be approved unread" "$out" "0 of $pages pages"
for n in $(seq "$pages"); do
	page=$(VEILCTL_APPROVER_TOKEN=$carol_token ./veilctl approvals "$id" -page "$n")
	has "page $n is shown" "${page%%$'\n'*}" "page $n of $pages"
done
end=$(printf '%s\n' "$page" | sed -n 's/^  [|>] //p' | tr -d '\n' | grep -c 'the last words' || true)
check "the last page holds the end of the call" "$end" 1
out=$(VEILCTL_APPROVER_TOKEN=$carol_token ./veilctl approve "$id" -sha256 "$hash")
has "read and approved by its hash" "$out" "is now approved"
has "the approved long call goes through" "$(authorize)" '"decision":"allow"'
log=$(./veilctl decisions list -from 1 -limit 100)
has "the data plane's ask is in the log" "$log" "research-agent  srv:lookup  ask (plane-ask)"
has "the log still verifies" "$(./veilctl decisions verify)" "verify"
# The log's redacted copy (-record-args) is cut short; the rest is only sealed.
clear=$(cat cp.db cp.db-wal 2> /dev/null | grep -ac 'the last words' || true)
check "the database does not hold the end of the long call in the clear" "$clear" 0

# Everything this script started is gone, and says so.
stop
sleep 0.3
left=""
for p in $(seq 17920 17929); do busy "$p" && left="$left $p"; done
check "nothing is left listening on 17920 to 17929" "$left" ""

if [ "$fails" -gt 0 ]; then echo "$fails checks failed"; exit 1; fi
echo "all passed"
