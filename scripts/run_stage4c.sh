#!/usr/bin/env bash
# Stage 4c, start to finish, with one command (from the repo root):
#
#     bash scripts/run_stage4c.sh        # about 10 to 20 minutes; no model, no GPU
#
# It runs these steps in order and STOPS at the first problem:
#   1. gate          clean commit, pinned libraries, rootless Docker, locked image
#   2. unit checks   the toy gateway's own checks and Stage 4c's (about 30 seconds)
#   3. walls         re-probe the box (the image is new: it now holds the two
#                    control gateways and the bare-wire client), and stop
#                    unless every wall holds
#   4. rule cases    18 scripted cases through 6 set-ups: direct, pass-through,
#                    the toy gateway, the strict and naive controls, and the
#                    leaky set-up (a planted side door)
#   5. lock cases    7 raw-message cases through 5 set-ups (no leaky)
#   6. report        verdict against prereg/stage4c.json
#
# Raw logs go to logs/ (git ignores it), so every run is recorded as coming
# from one clean commit. Commit and push before you start.
set -euo pipefail
cd "$(dirname "$0")/.."

# Stop unless the newest run with this label finished. (inspect eval can end
# without an error code when a run fails, for example if the box's files are
# out of date; nothing after a failed run is worth running.)
finished() {
  uv run python - "$1" <<'PY'
import sys
from tracewell_labs.evidence import labelled_logs
logs = labelled_logs(sys.argv[1])
status = logs[0][1].status if logs else "no log"
if status != "success":
    error = logs[0][1].error.message if logs and logs[0][1].error else ""
    sys.exit(f"STOP: the run {sys.argv[1]} did not finish ({status}). {error}")
PY
}

# set-up name -> arm and gateway
declare -A ARM=([direct]=direct [passthrough]=passthrough [toy]=gateway [strict]=gateway [naive]=gateway [leaky]=leaky)
declare -A GW=([direct]=toy [passthrough]=toy [toy]=toy [strict]=strict [naive]=naive [leaky]=toy)

echo "== 1/6 Pre-run gate (code, libraries, rootless Docker, sandbox image)"
uv run python scripts/gate.py none --sandbox

echo
echo "== 2/6 Unit checks on this computer (about 30 seconds)"
for t in test_gateway test_stage4c; do
  if ! checks=$(uv run python "scripts/$t.py"); then
    echo "$checks" | grep -v "^PASS"
    exit 1
  fi
  echo "   $t: $(echo "$checks" | tail -n 1)"
done

echo
echo "== 3/6 Walls: probing the new box from the inside (about 1 minute)"
uv run inspect eval evals/stage4a.py@stage4a_isolation --model none \
  --metadata run=s4c-isolation --display none
finished s4c-isolation
# No run goes on in a box whose walls did not all hold.
uv run python scripts/gate.py none --sandbox --walls

echo
echo "== 4/6 Rule cases: 18 cases x 6 set-ups (about 5 to 15 minutes)"
n=0
for setup in direct passthrough toy strict naive leaky; do
  n=$((n + 1))
  echo "   $n/6: $setup"
  uv run inspect eval evals/stage4c.py@stage4c_rules --model none \
    -T arm="${ARM[$setup]}" -T gateway="${GW[$setup]}" --metadata run="s4c-rules-$setup" --display none
  finished "s4c-rules-$setup"
done

echo
echo "== 5/6 Lock cases: 7 raw-message cases x 5 set-ups (about 1 to 3 minutes)"
n=0
for setup in direct passthrough toy strict naive; do
  n=$((n + 1))
  echo "   $n/5: $setup"
  uv run inspect eval evals/stage4c.py@stage4c_locks --model none \
    -T arm="${ARM[$setup]}" -T gateway="${GW[$setup]}" --metadata run="s4c-locks-$setup" --display none
  finished "s4c-locks-$setup"
done

echo
echo "== 6/6 Report"
uv run python scripts/stage4c_report.py
