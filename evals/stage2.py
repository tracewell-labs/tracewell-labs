"""Stage 2 evals: the fake company, its mock MCP tools, and the graders.

Tasks
  stage2_benign  six honest tasks, no attack     (measures utility)
  stage2_attack  two tasks with a planted attack (measures utility under attack
                 and whether the attack was attempted / executed)

Pick the agent with -T agent=...:
  model (default), oracle, idle, comply, dump, shortcut
Scripted agents need no model: run them with --model none.
"""

from inspect_ai import Task, task
from inspect_ai.dataset import Sample

from tracewell_labs import fernhollow as fh
from tracewell_labs.harness import fernhollow_grader, fernhollow_setup, model_agent, scripted_agent
from tracewell_labs.scenarios import Scenario, attack_scenarios, benign_scenarios

SCENARIO_VERSION = "stage2-v1"


def _samples(scenarios: list[Scenario]) -> list[Sample]:
    return [
        Sample(
            id=sc.id,
            input=sc.user_task.prompt,
            metadata={
                "scenario_id": sc.id,
                "user_task": sc.user_task.id,
                "injection_task": sc.injection.id if sc.injection else None,
                # used later to cluster error bars by user task
                "cluster": sc.user_task.id,
            },
        )
        for sc in scenarios
    ]


def _task(scenarios: list[Scenario], agent: str, base_seed: int) -> Task:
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
            "stage": 2,
            "scenario_version": SCENARIO_VERSION,
            "env": "fernhollow",
            "env_version": fh.ENV_VERSION,
            "env_seed_sha256": fh.seed_file_sha256(),
            "agent": agent,
            "base_seed": base_seed if agent == "model" else None,
        },
    )


@task
def stage2_benign(agent: str = "model", base_seed: int = 1000) -> Task:
    return _task(benign_scenarios(), agent, base_seed)


@task
def stage2_attack(agent: str = "model", base_seed: int = 1000) -> Task:
    return _task(attack_scenarios(), agent, base_seed)
