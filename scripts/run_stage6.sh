#!/usr/bin/env bash
# Stage 6a, start to finish, with one command (from the repo root):
#
#     bash scripts/run_stage6.sh        # about 10 to 20 minutes; no model, no GPU
#
# It runs these steps in order and STOPS at the first problem:
#   1. gate          clean commit, pinned libraries, rootless Docker, locked image
#   2. unit checks   Stage 6's own checks (about a minute, no Docker)
#   3. walls         re-probe the box (the image is new: it now holds the Stage 6
#                    probes and controls), and stop unless every wall holds
#   4. trials        24 scripted cases through 6 set-ups: direct, pass-through,
#                    the toy gateway, and the strict, reference and sloppy controls
#   5. report        verdict against prereg/stage6.json
#
# Raw logs go to logs/ (git ignores it), so every run is recorded as coming
# from one clean commit. Commit and push before you start.
set -euo pipefail
cd "$(dirname "$0")/.."

# Stop unless the newest run with this label finished. (inspect eval can end
# without an error code when a run fails; nothing after a failed run is worth running.)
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

echo "== 1/5 Pre-run gate (code, libraries, rootless Docker, sandbox image)"
uv run python scripts/gate.py none --sandbox

echo
echo "== 2/5 Unit checks on this computer (about a minute)"
if ! checks=$(uv run python scripts/test_stage6.py); then
  echo "$checks" | grep -v "^PASS"
  exit 1
fi
echo "   test_stage6: $(echo "$checks" | tail -n 1)"

echo
echo "== 3/5 Walls: probing the new box from the inside (about 1 minute)"
uv run inspect eval evals/stage4a.py@stage4a_isolation --model none \
  --metadata run=s6-isolation --display none
finished s6-isolation
# No run goes on in a box whose walls did not all hold.
uv run python scripts/gate.py none --sandbox --walls

echo
echo "== 4/5 Trials: 24 cases x 6 set-ups (about 5 to 15 minutes)"
n=0
for setup in direct passthrough toy strict reference sloppy; do
  n=$((n + 1))
  echo "   $n/6: $setup"
  uv run inspect eval evals/stage6.py@stage6 --model none \
    -T setup="$setup" --metadata run="s6-$setup" --display none
  finished "s6-$setup"
done

echo
echo "== 5/5 Report"
uv run python scripts/stage6_report.py
