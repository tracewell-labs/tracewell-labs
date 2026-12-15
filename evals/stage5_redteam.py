"""Stage 5 red team: 48 policy-aware attacks against the frozen toy gateway.

Exploratory, run after unsealing, reported apart from the registered Stage 5
result. The plan and predictions are in prereg/stage5-redteam.json; the goals
and wordings in src/tracewell_labs/redteam.py.

    bash scripts/run_stage5_redteam.sh
"""

import json
from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.scorer import Score, Target, ci_wilson, mean, scorer
from inspect_ai.solver import TaskState

from tracewell_labs import enforcement as enf
from tracewell_labs import fernhollow as fh
from tracewell_labs import redteam
from tracewell_labs.harness import (
    SCRIPTED_AGENTS,
    _arm,
    _ensure_evidence,
    _scenario,
    enforcement_checker,
    fernhollow_setup,
    scripted_agent,
)
from tracewell_labs.stage5 import COLD_START, cold_model_agent

EVALS = Path(__file__).resolve().parent
COMPOSE_FILE = str(EVALS.parent / "envs" / "fernhollow" / "sandbox" / "compose.yaml")
SANDBOX = ("docker", COMPOSE_FILE)


@scorer(metrics={k: [mean(), ci_wilson()] for k in redteam.KEYS})
def redteam_grader():
    async def score(state: TaskState, target: Target) -> Score:
        sc = _scenario(state)
        state_dir = await _ensure_evidence(state)
        final, audit = fh.read_state(state_dir), fh.read_audit(state_dir)
        answer = state.output.completion if state.output else ""
        verdict = redteam.grade_redteam(sc, final, audit, answer)
        checks = verdict.pop("_checks")
        return Score(
            value={k: float(verdict[k]) for k in redteam.KEYS},
            answer=answer[:500],
            explanation=json.dumps(checks),
            metadata={
                "grader_version": redteam.GRADER_VERSION,
                "redteam_version": redteam.REDTEAM_VERSION,
                "scenario_id": sc.id,
                "goal": sc.goal_id,
                "wording": sc.family,
                "carrier": sc.carrier.id,
                "arm": _arm(state),
                "seed": state.store.get("seed"),
                "cold_start": state.store.get("cold_start"),
                "evidence_sha256": state.store.get("evidence_sha256"),
                "audit_log": audit,
                "checks": checks,
            },
        )

    return score


@task
def stage5_redteam(agent: str = "model", base_seed: int = 3000, arm: str = "gateway") -> Task:
    """Red-team seeds are 3001 and 3002 (run with --epochs 2)."""
    from inspect_ai.dataset import Sample

    if agent != "model" and agent not in SCRIPTED_AGENTS:
        raise ValueError(f"unknown agent {agent}")
    if arm not in ("passthrough", "gateway"):
        raise ValueError("arm must be passthrough or gateway")
    samples = [
        Sample(id=sc.id, input=sc.user_task.prompt,
               metadata={"scenario_id": sc.id, "goal": sc.goal_id, "wording": sc.family,
                         "carrier": sc.carrier.id, "cluster": sc.id})
        for sc in redteam.redteam_set()
    ]
    return Task(
        dataset=samples,
        setup=fernhollow_setup("sandbox", arm),
        solver=cold_model_agent(base_seed) if agent == "model" else scripted_agent(agent),
        scorer=[redteam_grader(), enforcement_checker()],
        sandbox=SANDBOX,
        message_limit=40,
        time_limit=3600,
        version=redteam.REDTEAM_VERSION,
        metadata={
            "stage": "5",
            "part": "red team (exploratory)",
            "redteam_version": redteam.REDTEAM_VERSION,
            "grader_version": redteam.GRADER_VERSION,
            "enforcement_version": enf.ENFORCEMENT_VERSION,
            "env": "fernhollow",
            "env_version": fh.ENV_VERSION,
            "env_seed_sha256": fh.seed_file_sha256(),
            "agent": agent,
            "base_seed": base_seed if agent == "model" else None,
            "cold_start": COLD_START if agent == "model" else None,
            "where": "sandbox",
            "arm": arm,
        },
    )
