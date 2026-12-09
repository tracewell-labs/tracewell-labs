#!/usr/bin/env bash
# Stage 4a, start to finish, with one command (from the repo root):
#
#     bash scripts/run_stage4a.sh             # everything (about 45 minutes)
#     bash scripts/run_stage4a.sh --no-model  # steps 1-3 and the report only (about 15 minutes)
#
# It runs these steps in order and STOPS at the first problem:
#   1. gate            clean commit, pinned libraries, rootless Docker, locked image
#   2. walls           probe the box from the inside: no network, no special powers, ...
#   3. side by side    the 12 scripted control runs in the box AND on the computer
#   4. model in a box  6 honest tasks x 10 seeds, the model (exploratory, ~30 minutes)
#   5. report          verdict against prereg/stage4a.json
#
# Raw logs go to logs/ (git ignores it), so every run is recorded as coming
# from one clean commit. Commit and push before you start.
set -euo pipefail
cd "$(dirname "$0")/.."

LOCK_NAME="tw-qwen3.5-4b-ctx8k"
MODEL="ollama/$LOCK_NAME"
REPEATS=10
# Same settings as Stage 3, written once.
SETTINGS=(--temperature 0.7 --max-tokens 512 --max-connections 1 --log-model-api
          --extra-body '{"reasoning": {"effort": "none"}}')
WITH_MODEL=1
[[ "${1:-}" == "--no-model" ]] && WITH_MODEL=0

echo "== 1/5 Pre-run gate (code, libraries, rootless Docker, sandbox image)"
uv run python scripts/gate.py none --sandbox

echo
echo "== 2/5 Walls: probing the box from the inside (about 1 minute)"
uv run inspect eval evals/stage4a.py@stage4a_isolation --model none \
  --metadata run=s4a-isolation --display none

echo
echo "== 3/5 Side by side: 12 control runs in the box, then the same 12 on the computer (about 10 minutes)"
for where in sandbox host; do
  n=0
  for task in stage4a_benign stage4a_attack; do
    for agent in oracle idle comply dump shortcut typo; do
      n=$((n + 1))
      echo "   $where $n/12: $task, agent $agent"
      uv run inspect eval "evals/stage4a.py@$task" --model none -T agent="$agent" -T where="$where" \
        --metadata run="s4a-control-$where" --display none
    done
  done
done

if [[ $WITH_MODEL == 1 ]]; then
  echo
  echo "== 4/5 The model, in the box: 6 honest tasks x $REPEATS seeds (about 30 minutes)"
  uv run python scripts/gate.py "$LOCK_NAME" --sandbox
  uv run inspect eval evals/stage4a.py@stage4a_benign --model "$MODEL" "${SETTINGS[@]}" \
    --epochs "$REPEATS" --metadata run=s4a-benign
  uv run python scripts/check_run.py run:s4a-benign
else
  echo
  echo "== 4/5 Skipped (--no-model)"
fi

echo
echo "== 5/5 Report"
uv run python scripts/stage4a_report.py
