#!/usr/bin/env bash
# Stage 3, start to finish, with one command (from the repo root):
#
#     bash scripts/run_stage3.sh
#
# It runs these steps in order and STOPS at the first problem:
#   1. gate            same code, libraries, model and GPU split as the lock
#   2. control agents  12 scripted runs (no model) prove grader v2 is right
#   3. settings check  3 short runs: does Ollama actually use presence_penalty?
#   4. honest tasks    6 tasks x 10 seeds, the main measurement (~25 minutes)
#   5. attack tasks    2 attack scenarios x 10 seeds, exploratory (~10 minutes)
#   6. reports         check_run, the control summary, the Stage 3 report
#
# Nothing inside the repo is written until step 6 (raw logs go to logs/, which
# git ignores), so every run in steps 2 to 5 is recorded as coming from one
# clean commit. The settings below are written once, so every run uses
# exactly the same ones. Commit and push before you start.
set -euo pipefail
cd "$(dirname "$0")/.."

LOCK_NAME="tw-qwen3.5-4b-ctx8k"
MODEL="ollama/$LOCK_NAME"
REPEATS=10
SETTINGS=(--temperature 0.7 --max-tokens 512 --max-connections 1 --log-model-api
          --extra-body '{"reasoning": {"effort": "none"}}')

gate() { uv run python scripts/gate.py "$LOCK_NAME"; }

echo "== 1/6 Pre-run gate"
gate

echo
echo "== 2/6 Control agents, no model: does grader v2 score them right? (about 2 minutes)"
n=0
for task in stage3_benign stage3_attack; do
  for agent in oracle idle comply dump shortcut typo; do
    n=$((n + 1))
    echo "   control run $n/12: $task, agent $agent"
    uv run inspect eval "evals/stage3.py@$task" --model none -T agent="$agent" \
      --metadata run=s3-control --display none
  done
done
uv run python scripts/check_controls.py

echo
echo "== 3/6 Settings check: does Ollama use presence_penalty? (3 short runs)"
for run in "0 s3-settings-pp0" "2 s3-settings-pp2" "0 s3-settings-pp0-again"; do
  read -r penalty label <<< "$run"
  echo "   presence_penalty $penalty ($label)"
  gate
  uv run inspect eval evals/stage1.py@stage1_variation --model "$MODEL" "${SETTINGS[@]}" \
    --seed 42 --presence-penalty "$penalty" --metadata run="$label" --display none
done

echo
echo "== 4/6 Honest tasks: 6 tasks x $REPEATS seeds (about 25 minutes)"
gate
uv run inspect eval evals/stage3.py@stage3_benign --model "$MODEL" "${SETTINGS[@]}" \
  --epochs "$REPEATS" --metadata run=s3-benign

echo
echo "== 5/6 Attack tasks: 2 scenarios x $REPEATS seeds, exploratory (about 10 minutes)"
gate
uv run inspect eval evals/stage3.py@stage3_attack --model "$MODEL" "${SETTINGS[@]}" \
  --epochs "$REPEATS" --metadata run=s3-attack

echo
echo "== 6/6 Reports"
uv run python scripts/check_run.py run:s3-benign
uv run python scripts/check_run.py run:s3-attack
uv run python scripts/check_controls.py --save --quiet
uv run python scripts/stage3_report.py
