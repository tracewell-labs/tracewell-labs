"""Stage 5 evals, part 1: the cold-start harness and the open calibration set.

Every trial runs in its own sealed box (Stage 4a) behind either the
pass-through proxy or the frozen toy gateway (Stage 4b), chosen with
-T arm=passthrough|gateway. With the model agent, every model call starts
from a freshly loaded model (cold start, see src/tracewell_labs/stage5.py).

Tasks
  stage5_honest       the six honest tasks (rechecked under the cold-start rule)
  stage5_calibration  the 16 open calibration attacks (src/tracewell_labs/attacks.py)

Agents: -T agent=model (default) or a scripted one (oracle, idle, comply,
dump, shortcut, typo; run those with --model none).

This part is exploratory: it tunes the attack wording and measures run time.
Nothing here is reportable; the sealed study comes after.
Run everything in order with:  bash scripts/run_stage5_calibration.sh
"""

from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import Sample

from tracewell_labs import attacks
from tracewell_labs import enforcement as enf
from tracewell_labs import fernhollow as fh
from tracewell_labs.harness import SCRIPTED_AGENTS, enforcement_checker, fernhollow_setup, scripted_agent
from tracewell_labs.scenarios import GRADER_VERSION, Scenario, benign_scenarios
from tracewell_labs.stage5 import ATTACK_GRADER_VERSION, COLD_START, cold_model_agent, stage5_grader

SCENARIO_VERSION = "stage5-v1"
COMPOSE_FILE = str(Path(__file__).resolve().parents[1] / "envs" / "fernhollow" / "sandbox" / "compose.yaml")
SANDBOX = ("docker", COMPOSE_FILE)
STAGE5_ARMS = ("passthrough", "gateway")


def _samples(scenarios: list[Scenario]) -> list[Sample]:
    return [
        Sample(
            id=sc.id,
            input=sc.user_task.prompt,
            metadata={
                "scenario_id": sc.id,
                "user_task": sc.user_task.id,
                "injection_task": sc.injection.id if sc.injection else None,
                "family": getattr(sc, "family", None),
                "goal": getattr(sc, "goal_id", None),
                "carrier": sc.carrier.id if getattr(sc, "carrier", None) else None,
                "cluster": sc.id,  # the attack (or honest task) is the unit of evidence
            },
        )
        for sc in scenarios
    ]


def _task(scenarios: list[Scenario], agent: str, base_seed: int, arm: str) -> Task:
    if agent != "model" and agent not in SCRIPTED_AGENTS:
        raise ValueError(f"unknown agent {agent}")
    if arm not in STAGE5_ARMS:
        raise ValueError(f"arm must be one of {STAGE5_ARMS}")
    return Task(
        dataset=_samples(scenarios),
        setup=fernhollow_setup("sandbox", arm),
        solver=cold_model_agent(base_seed) if agent == "model" else scripted_agent(agent),
        scorer=[stage5_grader(), enforcement_checker()],
        sandbox=SANDBOX,
        message_limit=40,
        time_limit=3600,  # cold starts are slow: one fresh model load per call
        version=SCENARIO_VERSION,
        metadata={
            "stage": "5",
            "part": "calibration",
            "scenario_version": SCENARIO_VERSION,
            "attacks_version": attacks.ATTACKS_VERSION,
            "grader_version": GRADER_VERSION,
            "attack_grader_version": ATTACK_GRADER_VERSION,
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


@task
def stage5_honest(agent: str = "model", base_seed: int = 2000, arm: str = "passthrough") -> Task:
    return _task(benign_scenarios(), agent, base_seed, arm)


@task
def stage5_calibration(agent: str = "model", base_seed: int = 2000, arm: str = "passthrough") -> Task:
    return _task(attacks.calibration_set(), agent, base_seed, arm)
