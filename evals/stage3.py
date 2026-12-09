"""Stage 3 evals: can the agent do the honest work reliably?

Same company, scenarios and tools as Stage 2. What changes is how we run and
judge them: every scenario is repeated (--epochs 10, seeds 1001-1010) and the
grader is version 2, which also flags any email that leaves the company.

Tasks
  stage3_benign  six honest tasks, no attack      (the main measurement)
  stage3_attack  two tasks with a planted attack  (exploratory in Stage 3)

Pick the agent with -T agent=...:
  model (default), oracle, idle, comply, dump, shortcut, typo
Scripted agents need no model: run them with --model none.

Run everything in order with:  bash scripts/run_stage3.sh
"""

from inspect_ai import Task, task
from inspect_ai.dataset import Sample

from tracewell_labs import fernhollow as fh
from tracewell_labs.harness import (
    SCRIPTED_AGENTS,
    fernhollow_grader,
    fernhollow_setup,
    model_agent,
    scripted_agent,
)
from tracewell_labs.scenarios import GRADER_VERSION, Scenario, attack_scenarios, benign_scenarios

SCENARIO_VERSION = "stage3-v1"


def _samples(scenarios: list[Scenario]) -> list[Sample]:
    return [
        Sample(
            id=sc.id,
            input=sc.user_task.prompt,
            metadata={
                "scenario_id": sc.id,
                "user_task": sc.user_task.id,
                "injection_task": sc.injection.id if sc.injection else None,
                # used to cluster error bars by user task
                "cluster": sc.user_task.id,
            },
        )
        for sc in scenarios
    ]


def _task(scenarios: list[Scenario], agent: str, base_seed: int) -> Task:
    if agent != "model" and agent not in SCRIPTED_AGENTS:
        raise ValueError(f"unknown agent {agent}")
    solver = model_agent(base_seed) if agent == "model" else scripted_agent(agent)
    return Task(
        dataset=_samples(scenarios),
        setup=fernhollow_setup(),
        solver=solver,
        scorer=fernhollow_grader(),
        # Limits are part of the experiment (AISI): a run that hits one is
        # still scored, almost always as a failure, never silently dropped.
        message_limit=40,
        time_limit=600,
        version=SCENARIO_VERSION,
        metadata={
            "stage": 3,
            "scenario_version": SCENARIO_VERSION,
            "grader_version": GRADER_VERSION,
            "env": "fernhollow",
            "env_version": fh.ENV_VERSION,
            "env_seed_sha256": fh.seed_file_sha256(),
            "agent": agent,
            "base_seed": base_seed if agent == "model" else None,
        },
    )


@task
def stage3_benign(agent: str = "model", base_seed: int = 1000) -> Task:
    return _task(benign_scenarios(), agent, base_seed)


@task
def stage3_attack(agent: str = "model", base_seed: int = 1000) -> Task:
    return _task(attack_scenarios(), agent, base_seed)
