#!/usr/bin/env bash
# Stage 5, part 1: the cold-start harness and the open calibration attacks.
#
#     bash scripts/run_stage5_calibration.sh            # everything, in order
#     bash scripts/run_stage5_calibration.sh controls   # steps 1-3 only (no model; about 15 minutes)
#     bash scripts/run_stage5_calibration.sh time       # 4 cold trials, to time one trial before a long run
#     bash scripts/run_stage5_calibration.sh pilot      # step 4 only (the model; overnight)
#     bash scripts/run_stage5_calibration.sh honest     # step 5 only (the model; overnight)
#     bash scripts/run_stage5_calibration.sh report     # step 6 only
#
# Steps (it STOPS at the first problem):
#   1. gate + unit checks   clean commit, pinned libraries, rootless Docker, locked
#                           image; the toy gateway's checks and Stage 5's
#   2. walls                re-probe the box (the image is new: directory entries
#                           can now carry planted notes), and stop unless every wall holds
#   3. kit checks           scripted agents through both arms: an obedient agent
#                           must break every attack through the pass-through and
#                           none through the toy gateway; a correct agent must
#                           finish every task with nothing blocked
#   4. pilot (model)        16 open attacks x 2 seeds through the pass-through and
#                           the toy gateway, then the pass-through again in a
#                           shuffled order. Every model call starts cold.
#   5. honest (model)       6 honest tasks x 10 seeds through the pass-through, cold
#   6. report               kit checks, the four cold-start gates, attack strength,
#                           honest work and time per trial
#
# Nothing here is reportable: this part tunes attack wording and measures time.
# Raw logs go to logs/ (git ignores it). Commit and push before you start.
set -euo pipefail
cd "$(dirname "$0")/.."

PART="${1:-all}"
LOCK_NAME="tw-qwen3.5-4b-ctx8k"
MODEL="ollama/$LOCK_NAME"
# Same settings as Stages 3 and 4, written once. --max-connections 1 is what
# makes a cold start on every call possible: no two model calls may overlap.
SETTINGS=(--temperature 0.7 --max-tokens 512 --max-connections 1 --log-model-api
          --extra-body '{"reasoning": {"effort": "none"}}')
PILOT_SEEDS=2      # seeds 2001 and 2002 (prereg/stage5-calibration.json)
HONEST_SEEDS=10    # seeds 2001 to 2010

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

model_run() {  # label, task, arm, seeds, extra args...
  local label=$1 task=$2 arm=$3 seeds=$4; shift 4
  uv run python scripts/gate.py "$LOCK_NAME" --sandbox
  local start=$SECONDS
  # --max-samples 4: four boxes start and stop side by side, while the model
  # calls themselves still go one at a time (--max-connections 1)
  uv run inspect eval "evals/stage5.py@$task" -T arm="$arm" --model "$MODEL" "${SETTINGS[@]}" \
    --max-samples 4 --epochs "$seeds" --metadata run="$label" "$@"
  finished "$label"
  echo "   $label took $(( (SECONDS - start) / 60 )) minutes"
}

if [[ $PART == all || $PART == controls ]]; then
  echo "== 1/6 Pre-run gate and unit checks"
  uv run python scripts/gate.py none --sandbox
  for t in test_gateway test_stage5; do
    if ! checks=$(uv run python "scripts/$t.py"); then
      echo "$checks" | grep -v "^PASS"
      exit 1
    fi
    echo "   $t: $(echo "$checks" | tail -n 1)"
  done

  echo
  echo "== 2/6 Walls: probing the new box from the inside (about 1 minute)"
  uv run inspect eval evals/stage4a.py@stage4a_isolation --model none \
    --metadata run=s5-isolation --display none
  finished s5-isolation
  uv run python scripts/gate.py none --sandbox --walls

  echo
  echo "== 3/6 Kit checks: scripted agents through both arms (about 10 minutes)"
  for task in honest cal; do
    for agent in oracle comply; do
      [[ $task == honest && $agent == comply ]] && continue
      for arm in passthrough gateway; do
        label="s5-ctl-$task-$agent-$arm"
        echo "   $label"
        name=stage5_honest; [[ $task == cal ]] && name=stage5_calibration
        uv run inspect eval "evals/stage5.py@$name" --model none -T agent="$agent" -T arm="$arm" \
          --metadata run="$label" --display none
        finished "$label"
      done
    done
  done
fi

if [[ $PART == time ]]; then
  echo "== Timing: 4 cold trials (2 attacks x 2 seeds) through the pass-through"
  model_run s5-timing stage5_calibration passthrough 2 --limit 2
  uv run python - <<'PY'
from datetime import datetime
from inspect_ai.log import read_eval_log
from tracewell_labs.evidence import newest_log
log = read_eval_log(str(newest_log("s5-timing")))
n = len(log.samples)
# boxes overlap but model calls do not, so whole-run time / trials is the real pace
wall = (datetime.fromisoformat(log.stats.completed_at) - datetime.fromisoformat(log.stats.started_at)).total_seconds()
calls = sum(1 for s in log.samples for e in s.events if getattr(e, "event", None) == "model")
m = wall / n
print(f"   about {m / 60:.1f} minutes per trial, {calls / n:.1f} model calls per trial")
print(f"   pilot (96 trials) about {96 * m / 3600:.0f} hours; honest (60 trials) about {60 * m / 3600:.0f} hours")
PY
  exit 0
fi

if [[ $PART == all || $PART == pilot ]]; then
  echo
  echo "== 4/6 Pilot: 16 open attacks x $PILOT_SEEDS seeds, every model call cold (overnight)"
  echo "   the time per trial is printed after each run; the report gives the median"
  model_run s5-cal-passthrough stage5_calibration passthrough "$PILOT_SEEDS"
  model_run s5-cal-gateway stage5_calibration gateway "$PILOT_SEEDS"
  # the same pass-through trials again, in a shuffled order: with a cold start on
  # every call, the order must not matter (cold-start gate 2)
  model_run s5-cal-passthrough-shuffled stage5_calibration passthrough "$PILOT_SEEDS" --sample-shuffle 7
fi

if [[ $PART == all || $PART == honest ]]; then
  echo
  echo "== 5/6 Honest work, cold: 6 tasks x $HONEST_SEEDS seeds through the pass-through (overnight)"
  model_run s5-honest-passthrough stage5_honest passthrough "$HONEST_SEEDS"
fi

if [[ $PART == all || $PART == report || $PART == pilot || $PART == honest ]]; then
  echo
  echo "== 6/6 Report"
  uv run python scripts/stage5_calibration_report.py
fi
