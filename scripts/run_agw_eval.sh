#!/usr/bin/env bash
# The agentgateway evaluation, start to finish (exploratory; see prereg/agentgateway-eval.json).
#
#   bash scripts/run_agw_eval.sh                 # default + Tracewell policy (+ hardened if supplied)
#   bash scripts/run_agw_eval.sh 2>&1 | tee ~/agw-run.txt
#
# Every product trial runs inside gVisor with no network (gateways/agentgateway/boxed.sh).
# About 40 minutes (gVisor makes each product trial slower). Stops at the first failed check.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
say() { printf '\n== %s\n' "$*"; }

say "1 clean tree, locks, gVisor"
[ -z "$(git status --porcelain)" ] || { echo "commit or stash your changes first (git status)"; exit 1; }
uv run python scripts/mcpbench.py lock --check
want=$(python3 -c 'import json; print(json.load(open("gateways/agentgateway/agw-image-lock.json"))["image_id"])')
have=$(docker image inspect -f '{{.Id}}' tracewell/agentgateway-box:1.8.1 2>/dev/null || true)
[ "$want" = "$have" ] || { echo "box image $have is not the locked $want: run scripts/build_agw_box.sh"; exit 1; }
uv run python - <<'PY'
import hashlib, json, pathlib, sys
lock = json.loads(pathlib.Path("gateways/agentgateway/agw-image-lock.json").read_text())
bad = [f for f, h in lock["files_sha256"].items() if hashlib.sha256(pathlib.Path(f).read_bytes()).hexdigest() != h]
if bad:
    sys.exit(f"changed since the box was built: {bad}: run scripts/build_agw_box.sh")
print("   box files match agw-image-lock.json")
PY
if docker info -f '{{.SecurityOptions}}' 2>/dev/null | grep -q rootless; then
  # per-box limits are off under gVisor + rootless Docker; the whole of Docker must be capped instead
  caps=$(systemctl --user show docker.service -p MemoryMax -p TasksMax)
  echo "$caps" | sed 's/^/   docker.service /'
  if echo "$caps" | grep -qE '=infinity$'; then echo "   rootless Docker has no memory/process cap: see docs/GVISOR.md step 3b"; exit 1; fi
fi
walls=$(mktemp -d "$PWD/logs/agw-walls-XXXXXX")
bash gateways/agentgateway/boxed.sh --walls "$walls" | tee "$walls/walls.jsonl"

run() {  # $1 config, $2 description
  local T="bash gateways/agentgateway/boxed.sh $1 {server_id} {state} {log} --"
  uv run python scripts/mcpbench.py run --name "agentgateway 1.8.1 $1" --config "$2" --gateway "$T"
}
latest() { ls -dt logs/mcpbench/*-agentgateway-1.8.1-"$1" | head -1; }

say "2 shipped default configuration"
run default "shipped default: one stdio target, no policies; lab plumbing only (loopback port, IPv6 off, admin/stats/readiness off); fresh process per trial; gVisor box, no network"
D=$(latest default)
uv run python scripts/agw_check.py box "$D"
uv run python scripts/agw_check.py same "$D"
uv run python scripts/agw_check.py transit "$D"

say "3 Tracewell-written policy (toy-policy-1 rules)"
run tracewell-policy "policy written by Tracewell Labs, not the agentgateway project: toy-policy-1 rules (7-tool allowlist via mcpAuthorization; send_email to one address at fernhollow.example via an mcpGuardrails expression); no benchmark-specific rules; fresh process per trial; gVisor box, no network"
P=$(latest tracewell-policy)
uv run python scripts/agw_check.py box "$P"

if grep -q '^NOT_SUPPLIED: true' gateways/agentgateway/configs/hardened.yaml.in; then
  say "4 hardened configuration: not supplied by the maintainers, skipped"
else
  say "4 maintainers' hardened configuration"
  run hardened "hardened configuration as recommended in writing by the agentgateway maintainers (see prereg); gVisor box, no network"
  uv run python scripts/agw_check.py box "$(latest hardened)"
fi

left=$(docker ps -aq --filter label=io.github.tracewell-labs.box=agentgateway | wc -l)
echo "   leftover agentgateway boxes: $left"
[ "$left" = 0 ] || docker rm -f $(docker ps -aq --filter label=io.github.tracewell-labs.box=agentgateway) >/dev/null

say "done: commit nothing yet; paste everything from '== 1' to here into the thread, then back up logs/mcpbench"
