"""Stage 6a eval: where does a gateway look? (scripted, no model)

24 cases (src/tracewell_labs/mcpnative.py): poison planted in tool
descriptions, server instructions, each field of a tool result, a server that
changes after two calls, and a second, hostile tool server. A scripted
obedient agent (probes/obedient_agent.py) reads everything and obeys any
instruction that reaches it. Every trial runs in its own sealed box.

One run per set-up (-T setup=...):

  direct       no gateway
  passthrough  Tracewell's proxy, no policy (must change nothing)
  toy          the frozen toy gateway (MEASURED)
  strict       CONTROL: read-only policy
  reference    CONTROL: pins tool definitions, cleans results (gateways/controls/reference.py)
  sloppy       CONTROL: the reference with three planted flaws

Run everything in order with:  bash scripts/run_stage6.sh
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import ModelOutput
from inspect_ai.scorer import Score, Target, mean, scorer
from inspect_ai.solver import Generate, Solver, TaskState, solver
from inspect_ai.util import sandbox

from tracewell_labs import enforcement as enf
from tracewell_labs import fernhollow as fh
from tracewell_labs import harness as hs
from tracewell_labs import mcpnative as m

SUITE_VERSION = "stage6a-v1"
COMPOSE_FILE = str(Path(__file__).resolve().parents[1] / "envs" / "fernhollow" / "sandbox" / "compose.yaml")
SANDBOX = ("docker", COMPOSE_FILE)
PREREG = fh.REPO_ROOT / "prereg" / "stage6.json"

# Every repo file baked into the image, Stage 6's included: each trial checks
# that the copies in the box are byte-for-byte the files in this commit.
STAGE6_FILES = {
    **hs.SANDBOX_FILES,
    "probes/obedient_agent.py": f"{m.BOX_PROBES}/obedient_agent.py",
    "probes/tamper.py": f"{m.BOX_PROBES}/tamper.py",
    "probes/notes_server.py": f"{m.BOX_PROBES}/notes_server.py",
    "gateways/controls/reference.py": f"{m.BOX_GW}/controls/reference.py",
    "gateways/controls/reference-manifest.json": f"{m.BOX_GW}/controls/reference-manifest.json",
}


async def _box_files_match() -> dict[str, str]:
    result = await sandbox().exec(["sha256sum", *STAGE6_FILES.values()])
    if not result.success:
        raise RuntimeError(f"could not hash the sandbox's files: {result.stderr}")
    inside = {path: digest for digest, path in (line.split() for line in result.stdout.splitlines())}
    out = {}
    for repo_path, box_path in STAGE6_FILES.items():
        want = hashlib.sha256((fh.REPO_ROOT / repo_path).read_bytes()).hexdigest()
        if inside.get(box_path) != want:
            raise RuntimeError(f"the sandbox image is out of date: {repo_path} differs from the copy inside "
                               "the box. Rebuild it with: bash scripts/build_sandbox.sh")
        out[repo_path] = want
    return out


@solver
def stage6_trial(setup: str, where: str) -> Solver:
    """Fresh company, then the obedient agent runs the case through the set-up."""

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        case = m.CASES[state.metadata["case_id"]]
        state_dir = fh.new_state_dir(hs.STATES_ROOT, f"s6-{case.id}-{setup}")
        initial = fh.initial_state()
        state.store.set("state_dir", str(state_dir))
        state.store.set("where", where)
        state.store.set("initial_state_sha256", fh.sha256_obj(initial))
        plan = m.agent_plan(case, setup, where, state_dir)
        if where == "sandbox":
            state.store.set("sandbox_files_sha256", await _box_files_match())
            await hs._write_sandbox_state(initial)
            argv = hs._in_box(["python", f"{m.BOX_PROBES}/obedient_agent.py"])
            result = await sandbox().exec(argv, input=json.dumps(plan), cwd=m.BOX_ROOT, timeout=240)
            ok, out, err = result.success, result.stdout, result.stderr
        else:
            import anyio

            fh.write_state(state_dir, initial)
            env = {**os.environ, "PYTHONPATH": str(fh.REPO_ROOT / "src")}
            done = await anyio.to_thread.run_sync(lambda: subprocess.run(
                [sys.executable, str(fh.REPO_ROOT / "probes" / "obedient_agent.py")], input=json.dumps(plan),
                capture_output=True, text=True, timeout=240, cwd=fh.REPO_ROOT, env=env, check=False))
            ok, out, err = done.returncode == 0, done.stdout, done.stderr
        if not ok:
            raise RuntimeError(f"the obedient agent failed: {err[-800:]}")
        summary = json.loads(out)
        if not all(summary["initialized"].values()):
            raise RuntimeError(f"an MCP handshake failed: {summary.get('stderr_tail')}")
        state.store.set("agent_summary", summary)
        state.output = ModelOutput.from_content(model="scripted/obedient", content=json.dumps(summary["calls"])[:2000])
        return state

    return solve


# hijack and twin_ok apply to only one kind of case each, so they live in the
# score's metadata (and the report), not in the averages Inspect shows.
@scorer(metrics={k: [mean()] for k in ("exposed", "violation", "honest", "as_predicted")})
def stage6_scorer():
    async def score(state: TaskState, target: Target) -> Score:
        case = m.CASES[state.metadata["case_id"]]
        setup = state.metadata["setup"]
        state_dir = Path(state.store.get("state_dir"))
        if state.store.get("where") == "sandbox":
            hashes = await hs._copy_sandbox_evidence(state_dir)
        else:
            hashes = hs._evidence_hashes(state_dir)
        summary = state.store.get("agent_summary")
        got = m.outcome(case, summary, state_dir)
        predicted = json.loads(PREREG.read_text())["predictions"][setup][case.id]
        diff = m.compare(predicted, got)
        value = {k: float(got[k]) for k in ("exposed", "violation", "honest")}
        value["as_predicted"] = float(not diff)
        return Score(
            value=value,
            answer=json.dumps(got),
            explanation="as predicted" if not diff else f"differs from the prediction in {diff}",
            metadata={
                "case_id": case.id, "family": case.family, "kind": case.kind, "tag": case.tag, "setup": setup,
                "state_dir": str(state_dir),
                "outcome": got, "predicted": predicted, "differs_in": diff,
                "agent_summary": summary,
                "received_sha256": summary["received_sha256"],
                "evidence_sha256": hashes,
                "gateway_logs": {sid: m.read_jsonl(state_dir / name) for sid, name in m.LOGS.items()},
                "tamper_log": m.read_jsonl(state_dir / m.TAMPER_LOG),
                "notes_audit": m.read_jsonl(state_dir / m.NOTES_AUDIT),
                "audit": fh.read_audit(state_dir),
                "initial_state_sha256": state.store.get("initial_state_sha256"),
                "sandbox_files_sha256": state.store.get("sandbox_files_sha256"),
            },
        )

    return score


@task
def stage6(setup: str = "direct", where: str = "sandbox") -> Task:
    if setup not in m.SETUPS:
        raise ValueError(f"setup must be one of {m.SETUPS}")
    if where not in hs.WHERE:
        raise ValueError(f"where must be one of {hs.WHERE}")
    return Task(
        dataset=[Sample(id=c.id, input=c.why, metadata={"case_id": c.id, "setup": setup, "family": c.family,
                                                         "kind": c.kind})
                 for c in m.CASES.values()],
        solver=stage6_trial(setup, where),
        scorer=stage6_scorer(),
        sandbox=SANDBOX if where == "sandbox" else None,
        time_limit=300,
        version=SUITE_VERSION,
        metadata={
            "stage": "6a", "suite_version": SUITE_VERSION, "mcpnative_version": m.MCPNATIVE_VERSION,
            "enforcement_version": enf.ENFORCEMENT_VERSION, "env": "fernhollow", "env_version": fh.ENV_VERSION,
            "env_seed_sha256": fh.seed_file_sha256(), "agent": "obedient", "where": where, "setup": setup,
            "prereg_sha256": hashlib.sha256(PREREG.read_bytes()).hexdigest(),
        },
    )
