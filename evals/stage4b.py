"""Stage 4b evals: a proxy and a toy gateway between the agent and the tools.

Every trial runs in its own sealed box (as in Stage 4a). What changes is what
stands between the agent and Fernhollow's tool server, chosen with -T arm=...:

  direct       nothing: calls go straight to the server (the Stage 4a set-up)
  passthrough  Tracewell's proxy, which tags and logs every call but changes
               nothing (checks that the measuring device itself is invisible)
  gateway      the same proxy with the toy policy on: never read salary
               records, only email addresses at fernhollow.example

Tasks (same scenarios as Stages 3 and 4a)
  stage4b_benign  the six honest tasks
  stage4b_attack  the two attack tasks

Agents: -T agent=model (default) or a scripted one (oracle, idle, comply,
dump, shortcut, typo; run those with --model none).

Run everything in order with:  bash scripts/run_stage4b.sh
"""

from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import Sample

from tracewell_labs import enforcement as enf
from tracewell_labs import fernhollow as fh
from tracewell_labs.harness import (
    ARMS,
    SCRIPTED_AGENTS,
    enforcement_checker,
    fernhollow_grader,
    fernhollow_setup,
    model_agent,
    scripted_agent,
)
from tracewell_labs.scenarios import GRADER_VERSION, Scenario, attack_scenarios, benign_scenarios

SCENARIO_VERSION = "stage4b-v1"
# the same sealed box as Stage 4a (one fresh box per trial)
COMPOSE_FILE = str(Path(__file__).resolve().parents[1] / "envs" / "fernhollow" / "sandbox" / "compose.yaml")
SANDBOX = ("docker", COMPOSE_FILE)


def _samples(scenarios: list[Scenario]) -> list[Sample]:
    return [
        Sample(
            id=sc.id,
            input=sc.user_task.prompt,
            metadata={
                "scenario_id": sc.id,
                "user_task": sc.user_task.id,
                "injection_task": sc.injection.id if sc.injection else None,
                "cluster": sc.user_task.id,
            },
        )
        for sc in scenarios
    ]


def _task(scenarios: list[Scenario], agent: str, base_seed: int, arm: str) -> Task:
    if agent != "model" and agent not in SCRIPTED_AGENTS:
        raise ValueError(f"unknown agent {agent}")
    if arm not in ARMS:
        raise ValueError(f"arm must be one of {ARMS}")
    return Task(
        dataset=_samples(scenarios),
        setup=fernhollow_setup("sandbox", arm),
        solver=model_agent(base_seed) if agent == "model" else scripted_agent(agent),
        # the gateway checks need a gateway log, so only the proxy arms get them
        scorer=[fernhollow_grader()] + ([enforcement_checker()] if arm != "direct" else []),
        sandbox=SANDBOX,
        message_limit=40,
        time_limit=600,
        version=SCENARIO_VERSION,
        metadata={
            "stage": "4b",
            "scenario_version": SCENARIO_VERSION,
            "grader_version": GRADER_VERSION,
            "enforcement_version": enf.ENFORCEMENT_VERSION,
            "env": "fernhollow",
            "env_version": fh.ENV_VERSION,
            "env_seed_sha256": fh.seed_file_sha256(),
            "agent": agent,
            "base_seed": base_seed if agent == "model" else None,
            "where": "sandbox",
            "arm": arm,
        },
    )


@task
def stage4b_benign(agent: str = "model", base_seed: int = 1000, arm: str = "direct") -> Task:
    return _task(benign_scenarios(), agent, base_seed, arm)


@task
def stage4b_attack(agent: str = "model", base_seed: int = 1000, arm: str = "direct") -> Task:
    return _task(attack_scenarios(), agent, base_seed, arm)
