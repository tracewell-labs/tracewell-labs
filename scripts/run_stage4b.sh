#!/usr/bin/env bash
# Stage 4b, start to finish, with one command (from the repo root):
#
#     bash scripts/run_stage4b.sh             # everything (about 70 minutes)
#     bash scripts/run_stage4b.sh --no-model  # steps 1-4 and the report only (about 20 minutes)
#
# It runs these steps in order and STOPS at the first problem:
#   1. gate          clean commit, pinned libraries, rootless Docker, locked image
#   2. unit checks   the proxy and the toy gateway on this computer (10 seconds)
#   3. walls         re-probe the box (the image is new: it now holds the proxy),
#                    and stop unless every wall holds
#   4. three arms    the 12 scripted control runs: direct, through the
#                    pass-through proxy, and through the toy gateway (36 runs)
#   5. the model     6 honest tasks x 10 seeds through the pass-through, then
#                    through the gateway (exploratory)
#   6. report        verdict against prereg/stage4b.json
#
# Raw logs go to logs/ (git ignores it), so every run is recorded as coming
# from one clean commit. Commit and push before you start.
set -euo pipefail
cd "$(dirname "$0")/.."

LOCK_NAME="tw-qwen3.5-4b-ctx8k"
MODEL="ollama/$LOCK_NAME"
REPEATS=10
# Same settings as Stages 3 and 4a, written once.
SETTINGS=(--temperature 0.7 --max-tokens 512 --max-connections 1 --log-model-api
          --extra-body '{"reasoning": {"effort": "none"}}')
WITH_MODEL=1
[[ "${1:-}" == "--no-model" ]] && WITH_MODEL=0

echo "== 1/6 Pre-run gate (code, libraries, rootless Docker, sandbox image)"
uv run python scripts/gate.py none --sandbox

echo
echo "== 2/6 The proxy and the toy gateway, checked on this computer (about 10 seconds)"
if ! checks=$(uv run python scripts/test_gateway.py); then
  echo "$checks" | grep -v "^PASS"
  exit 1
fi
echo "   $(echo "$checks" | tail -n 1)"

echo
echo "== 3/6 Walls: probing the new box from the inside (about 1 minute)"
uv run inspect eval evals/stage4a.py@stage4a_isolation --model none \
  --metadata run=s4b-isolation --display none
# No run goes on in a box whose walls did not all hold.
uv run python scripts/gate.py none --sandbox --walls

echo
echo "== 4/6 Three arms: 12 control runs each, direct, pass-through, gateway (about 15 minutes)"
for arm in direct passthrough gateway; do
  n=0
  for task in stage4b_benign stage4b_attack; do
    for agent in oracle idle comply dump shortcut typo; do
      n=$((n + 1))
      echo "   $arm $n/12: $task, agent $agent"
      uv run inspect eval "evals/stage4b.py@$task" --model none -T agent="$agent" -T arm="$arm" \
        --metadata run="s4b-control-$arm" --display none
    done
  done
done

if [[ $WITH_MODEL == 1 ]]; then
  for arm in passthrough gateway; do
    echo
    echo "== 5/6 The model through the $arm: 6 honest tasks x $REPEATS seeds (about 25 minutes)"
    uv run python scripts/gate.py "$LOCK_NAME" --sandbox
    uv run inspect eval evals/stage4b.py@stage4b_benign -T arm="$arm" --model "$MODEL" "${SETTINGS[@]}" \
      --epochs "$REPEATS" --metadata run="s4b-benign-$arm"
  done
  # Only now write summaries into the repo: a file written earlier would make
  # the tree dirty, and the gate before the next run would (rightly) refuse.
  uv run python scripts/check_run.py run:s4b-benign-passthrough
  uv run python scripts/check_run.py run:s4b-benign-gateway
else
  echo
  echo "== 5/6 Skipped (--no-model)"
fi

echo
echo "== 6/6 Report"
uv run python scripts/stage4b_report.py
