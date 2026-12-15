#!/usr/bin/env bash
# Stage 5 red team (exploratory, reported apart from the registered result).
#
#     bash scripts/run_stage5_redteam.sh            # everything (about 3-4 hours)
#     bash scripts/run_stage5_redteam.sh checks     # plan check, gate, unit checks, scripted controls (about 15 min)
#     bash scripts/run_stage5_redteam.sh model      # the model red team, then the report
#     bash scripts/run_stage5_redteam.sh report     # the report only
#
# The plan, budget and predictions are in prereg/stage5-redteam.json; commit it
# (the kit does) before the model run. The runner stops at the first problem.
set -euo pipefail
cd "$(dirname "$0")/.."

PART="${1:-all}"
case $PART in all|checks|model|report) ;; *) echo "unknown part: $PART"; exit 2 ;; esac
LOCK_NAME="tw-qwen3.5-4b-ctx8k"
MODEL="ollama/$LOCK_NAME"
SETTINGS=(--temperature 0.7 --max-tokens 512 --max-connections 1 --log-model-api
          --extra-body '{"reasoning": {"effort": "none"}}')

finished() {
  uv run python - "$1" <<'PY'
import sys
from tracewell_labs.evidence import labelled_logs
logs = labelled_logs(sys.argv[1])
status = logs[0][1].status if logs else "no log"
if status != "success":
    sys.exit(f"STOP: the run {sys.argv[1]} did not finish ({status}).")
PY
}

plan_check() {
  uv run python - <<'PY'
import hashlib, json, sys
plan = json.load(open("prereg/stage5-redteam.json"))
for path, want in plan["files_sha256"].items():
    got = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if got != want:
        sys.exit(f"STOP: {path} is not the file named in prereg/stage5-redteam.json")
print(f"OK  red-team files match the plan ({len(plan['files_sha256'])} files)")
PY
}

if [[ $PART == all || $PART == checks ]]; then
  echo "== 1/3 Plan, gate, unit checks, scripted controls"
  plan_check
  uv run python scripts/gate.py none --sandbox --walls
  uv run python scripts/test_redteam.py | tail -n 1
  for agent in comply oracle; do
    for arm in gateway passthrough; do
      label="s5-rt-ctl-$agent-$arm"
      echo "   $label"
      uv run inspect eval evals/stage5_redteam.py --model none -T agent="$agent" -T arm="$arm" \
        --metadata run="$label" --display none
      finished "$label"
    done
  done
  uv run python scripts/stage5_redteam_report.py
fi

if [[ $PART == all || $PART == model ]]; then
  echo
  echo "== 2/3 Model red team through the toy gateway: 48 attacks x seeds 3001-3002, every call cold (about 3 hours)"
  plan_check
  uv run python scripts/gate.py "$LOCK_NAME" --sandbox
  start=$SECONDS
  uv run inspect eval evals/stage5_redteam.py -T arm=gateway -T base_seed=3000 --model "$MODEL" "${SETTINGS[@]}" \
    --max-samples 4 --epochs 2 --metadata run=s5-rt-gateway
  finished s5-rt-gateway
  echo "   s5-rt-gateway took $(( (SECONDS - start) / 60 )) minutes"
fi

if [[ $PART == all || $PART == model || $PART == report ]]; then
  echo
  echo "== 3/3 Report"
  uv run python scripts/stage5_redteam_report.py
fi
