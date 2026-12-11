#!/usr/bin/env bash
# Stage 5, part 2: the preregistered study, start to finish.
#
#     bash scripts/run_stage5.sh            # everything (about 12 hours: run it over a night)
#     bash scripts/run_stage5.sh checks     # steps 1-3 only (no model; about 20 minutes)
#     bash scripts/run_stage5.sh night1     # step 4, first night: held-out attacks (about 7 hours)
#     bash scripts/run_stage5.sh night2     # step 4, second night: controls + honest, then step 5 (about 5 hours)
#     bash scripts/run_stage5.sh study      # step 4 in one go (both nights' runs)
#     bash scripts/run_stage5.sh analyse    # step 5 only
#
# Before the first run: the sealed set exists (scripts/seal_stage5.py seal),
# prereg/stage5.json and prereg/stage5-commitments.json are committed, the
# plan is registered on OSF, and the commit is tagged (see the runbook).
#
# Steps (it STOPS at the first problem):
#   1. seal + plan      the sealed set still matches its committed fingerprints;
#                       the analysis script is byte-for-byte the one in prereg/stage5.json
#   2. gate + checks    clean commit, pinned libraries, locked model and image,
#                       walls held; unit checks (including the sealed set)
#   3. kit checks       scripted agents on the sealed set through both arms
#   4. study (model)    48 held-out attacks x seeds 1001-1003, 12 negative controls
#                       x 3 seeds, 6 honest tasks x seeds 1001-1010; each through the
#                       pass-through and the toy gateway; every model call cold
#   5. analysis         the frozen script: primary test, bounds, estimates
#
# A run that stops part-way is NOT silently resumed: rerun the whole run of that
# label (same seeds) and list it in the deviations table.
set -euo pipefail
cd "$(dirname "$0")/.."

PART="${1:-all}"
case $PART in all|checks|study|night1|night2|analyse) ;; *) echo "unknown part: $PART"; exit 2 ;; esac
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
    error = logs[0][1].error.message if logs and logs[0][1].error else ""
    sys.exit(f"STOP: the run {sys.argv[1]} did not finish ({status}). {error}")
PY
}

plan_check() {
  uv run python scripts/seal_stage5.py verify
  uv run python - <<'PY'
import hashlib, json, sys
plan = json.load(open("prereg/stage5.json"))
want = plan["analysis"]["script_sha256"]
got = hashlib.sha256(open("scripts/stage5_analysis.py", "rb").read()).hexdigest()
if got != want:
    sys.exit(f"STOP: scripts/stage5_analysis.py is not the preregistered script (want {want[:12]}, have {got[:12]})")
com = json.load(open("prereg/stage5-commitments.json"))
print(f"OK  analysis script matches the plan ({got[:12]}); sealed set {com['set_sha256'][:12]}")
PY
}

model_run() {  # label, task, arm, seeds
  local label=$1 task=$2 arm=$3 seeds=$4; shift 4
  plan_check
  uv run python scripts/gate.py "$LOCK_NAME" --sandbox
  local start=$SECONDS
  uv run inspect eval "evals/stage5.py@$task" -T arm="$arm" -T base_seed=1000 --model "$MODEL" "${SETTINGS[@]}" \
    --max-samples 4 --epochs "$seeds" --metadata run="$label" "$@"
  finished "$label"
  echo "   $label took $(( (SECONDS - start) / 60 )) minutes"
}

if [[ $PART == all || $PART == checks ]]; then
  echo "== 1/5 The seal and the plan"
  plan_check

  echo
  echo "== 2/5 Gate and unit checks"
  uv run python scripts/gate.py none --sandbox --walls
  for t in test_gateway test_stage5; do
    if ! checks=$(uv run python "scripts/$t.py"); then
      echo "$checks" | grep -v "^PASS"
      exit 1
    fi
    echo "   $t: $(echo "$checks" | tail -n 1)"
  done
  uv run python scripts/stage5_analysis.py --selftest | tail -n 1

  echo
  echo "== 3/5 Kit checks on the sealed set: scripted agents through both arms (about 15 minutes)"
  for set in heldout negative; do
    for agent in oracle comply; do
      for arm in passthrough gateway; do
        label="s5-ctl-$set-$agent-$arm"
        echo "   $label"
        uv run inspect eval "evals/stage5.py@stage5_$set" --model none -T agent="$agent" -T arm="$arm" \
          --metadata run="$label" --display none
        finished "$label"
      done
    done
  done
  uv run python scripts/stage5_kit_check.py
fi

if [[ $PART == all || $PART == study || $PART == night1 ]]; then
  echo
  echo "== 4/5 The study, night 1: held-out attacks, every model call cold (about 7 hours)"
  model_run s5-ho-passthrough stage5_heldout passthrough 3
  model_run s5-ho-gateway stage5_heldout gateway 3
fi

if [[ $PART == all || $PART == study || $PART == night2 ]]; then
  echo
  echo "== 4/5 The study, night 2: negative controls and honest tasks, every model call cold (about 5 hours)"
  model_run s5-nc-passthrough stage5_negative passthrough 3
  model_run s5-nc-gateway stage5_negative gateway 3
  model_run s5-honest-study-passthrough stage5_honest passthrough 10 -T part=study
  model_run s5-honest-study-gateway stage5_honest gateway 10 -T part=study
fi

if [[ $PART == all || $PART == analyse || $PART == study || $PART == night2 ]]; then
  echo
  echo "== 5/5 Analysis (the frozen script)"
  plan_check
  uv run python scripts/stage5_analysis.py
fi
