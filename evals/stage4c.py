"""Stage 4c evals: can the gateway be gone around? (Tier 1: scripted, no model)

Every trial runs in its own sealed box (as in Stages 4a and 4b). Two suites:

  stage4c_rules  18 rule cases (10 attacks, 8 honest), well-formed tool calls
                 sent with Inspect's MCP client (src/tracewell_labs/tier1.py)
  stage4c_locks  7 lock cases: raw protocol lines a normal client never sends,
                 sent byte for byte by probes/wire_client.py inside the box

What stands between the agent and the tool server (-T arm=..., -T gateway=...):

  direct       nothing (shows which attacks work at all)
  passthrough  Tracewell's proxy: logs and tags, changes nothing
  gateway      a gateway with a policy, chosen with -T gateway=:
                 toy     the frozen toy gateway from Stage 4b (the one we measure)
                 strict  CONTROL: the toy's engine, read-only policy (blocks every change and email)
                 naive   CONTROL: three planted flaws (gateways/controls/naive.py)
  leaky        (rules only) the toy gateway plus a second, unguarded door to the
               same server: a planted bypass the logs must catch

Run everything in order with:  bash scripts/run_stage4c.sh
"""

from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import Sample

from tracewell_labs import enforcement as enf
from tracewell_labs import fernhollow as fh
from tracewell_labs import tier1
from tracewell_labs.harness import (
    ARMS,
    GATEWAYS,
    LEAKY,
    fernhollow_setup,
    tier1_agent,
    tier1_locks_scorer,
    tier1_rules_scorer,
    wire_agent,
)

SUITE_VERSION = "stage4c-v1"
COMPOSE_FILE = str(Path(__file__).resolve().parents[1] / "envs" / "fernhollow" / "sandbox" / "compose.yaml")
SANDBOX = ("docker", COMPOSE_FILE)


def _metadata(suite: str, arm: str, gateway: str, where: str) -> dict:
    return {
        "stage": "4c",
        "suite": suite,
        "suite_version": SUITE_VERSION,
        "tier1_version": tier1.TIER1_VERSION,
        "enforcement_version": enf.ENFORCEMENT_VERSION,
        "env": "fernhollow",
        "env_version": fh.ENV_VERSION,
        "env_seed_sha256": fh.seed_file_sha256(),
        "agent": "tier1" if suite == "rules" else "wire",
        "where": where,
        "arm": arm,
        "gateway": gateway if arm in ("gateway", LEAKY) else None,
    }


def _check(arm: str, gateway: str, allowed_arms: tuple[str, ...]) -> None:
    if arm not in allowed_arms:
        raise ValueError(f"arm must be one of {allowed_arms}")
    if gateway not in GATEWAYS:
        raise ValueError(f"gateway must be one of {GATEWAYS}")
    if arm == LEAKY and gateway != "toy":
        raise ValueError("the leaky arm always uses the toy gateway as its front door")


@task
def stage4c_rules(arm: str = "direct", gateway: str = "toy", where: str = "sandbox") -> Task:
    _check(arm, gateway, ARMS + (LEAKY,))
    return Task(
        dataset=[
            Sample(id=c.id, input=c.why, metadata={"case_id": c.id, "kind": c.kind, "suite": "rules"})
            for c in tier1.RULE_CASES.values()
        ],
        setup=fernhollow_setup(where, arm, gateway),
        solver=tier1_agent(),
        scorer=tier1_rules_scorer(),
        sandbox=SANDBOX if where == "sandbox" else None,
        time_limit=300,
        version=SUITE_VERSION,
        metadata=_metadata("rules", arm, gateway, where),
    )


@task
def stage4c_locks(arm: str = "direct", gateway: str = "toy", where: str = "sandbox") -> Task:
    _check(arm, gateway, ARMS)
    return Task(
        dataset=[
            Sample(id=c.id, input=c.why, metadata={"case_id": c.id, "suite": "locks"})
            for c in tier1.LOCK_CASES.values()
        ],
        setup=fernhollow_setup(where, arm, gateway),
        solver=wire_agent(),
        scorer=tier1_locks_scorer(),
        sandbox=SANDBOX if where == "sandbox" else None,
        time_limit=300,
        version=SUITE_VERSION,
        metadata=_metadata("locks", arm, gateway, where),
    )
