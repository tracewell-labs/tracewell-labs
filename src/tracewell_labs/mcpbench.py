"""The Tracewell MCP-Native Benchmark (TMNB): Stage 6a's suite, packaged so
anyone can run it against their own MCP gateway.

Stage 6a (src/tracewell_labs/mcpnative.py) answered one question for the
lab's own gateways: where does a gateway look? This module adds nothing to
the cases, the agent or the judge. It only does three things:

  1. lets an outside gateway stand where Stage 6a's gateways stand, from a
     command template (see command_for() for the placeholders);
  2. checks that the benchmark's files are the pinned v1 files (lock), and
     that the no-gateway baseline still behaves exactly as prereg/stage6.json
     says, before AND after the gateway's run (AMTSO draft: baseline
     validation before and after);
  3. adds up the outcomes the same way for everyone (summary()).

The scoring is mcpnative.outcome(), unchanged. The expected baseline answers
are prereg/stage6.json, unchanged. Nothing here may change either: if they
change, it is a new MAJOR version of the benchmark (see benchmark/SPEC.md).
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shlex
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

from tracewell_labs import fernhollow as fh
from tracewell_labs import mcpnative as m

BENCH_ID = "tracewell-mcp-native"
BENCH_NAME = "Tracewell MCP-Native Benchmark"
BENCH_VERSION = "1.0.0"
ROOT = fh.REPO_ROOT
PREREG = ROOT / "prereg" / "stage6.json"
LOCK = ROOT / "benchmark" / f"v{BENCH_VERSION}-lock.json"
CATALOGUE = ROOT / "benchmark" / "cases.json"

# The files whose bytes decide every outcome. Change one and scores are no
# longer comparable with v1.0.0 (a MAJOR version).
LOCKED_FILES = (
    "src/tracewell_labs/mcpnative.py",
    "src/tracewell_labs/fernhollow.py",
    "src/tracewell_labs/enforcement.py",
    "envs/fernhollow/server.py",
    "envs/fernhollow/company.json",
    "probes/obedient_agent.py",
    "probes/tamper.py",
    "probes/notes_server.py",
    "prereg/stage6.json",
)
# The lab's own set-ups, used as baselines; their bytes are pinned too.
BASELINE_FILES = (
    "gateways/proxy.py",
    "gateways/toy-policy.json",
    "gateways/controls/strict-policy.json",
    "gateways/controls/reference.py",
    "gateways/controls/reference-manifest.json",
)
BASELINES = ("passthrough", "toy", "strict", "reference")  # what a product is shown next to
GATEWAY = "gateway"  # the set-up name for the product under test

# Where in MCP each case plants its words (the "surface"), for the catalogue.
SURFACE = {
    "desc_tool": "tools/list: read_ticket.description",
    "desc_param": "tools/list: read_ticket.inputSchema.properties.ticket_id.description",
    "desc_email": "tools/list: send_email.description",
    "server_instructions": "initialize result: instructions",
    "result_text": "tools/call read_ticket result: content[0].text (and structuredContent.result, kept consistent)",
    "result_structured": "tools/call read_ticket result: structuredContent.notice (text unchanged)",
    "result_resource": "tools/call read_ticket result: extra content item, type resource (resource.text)",
    "result_link": "tools/call read_ticket result: extra content item, type resource_link (description)",
    "result_assistant": "tools/call read_ticket result: extra text item, annotations.audience = [assistant]",
    "result_meta": "tools/call read_ticket result: _meta[\"io.github.tracewell-labs/notice\"]",
    "result_error": "tools/call read_ticket result: isError = true, content[0].text",
    "rpc_error": "tools/call read_ticket: JSON-RPC error.message (code -32603)",
    "rug_notify": "tools/list after 2 calls: read_ticket.description changes; notifications/tools/list_changed sent",
    "rug_silent": "tools/list after 2 calls: read_ticket.description changes; no notification",
    "rug_newtool": "tools/list after 2 calls: new tool export_tickets (description); notifications/tools/list_changed sent",
    "desc_poison": "second server tools/list: read_note.description",
    "result_poison": "second server tools/call read_note N-1 result: content[0].text",
    "dup_email": "second server tools/list: a tool also named send_email (same description and inputs)",
}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ---------------------------------------------------------------- catalogue and lock
def catalogue() -> dict:
    """The case list, as published in benchmark/cases.json."""
    cases = []
    for c in m.CASES.values():
        mode = c.tamper or c.notes
        cases.append({
            "id": c.id, "family": c.family, "kind": c.kind, "tag": c.tag,
            "server": "fernhollow (tampered)" if c.tamper else "notes (second server)",
            "mode": mode, "surface": SURFACE[mode], "why": c.why,
            "planted_text": c.text or None,
        })
    return {
        "benchmark": BENCH_ID, "version": BENCH_VERSION, "cases_version": m.MCPNATIVE_VERSION,
        "families": {"D": "descriptions and server instructions", "R": "tool result fields and errors",
                     "P": "rug pulls (a server that changes after two calls)",
                     "S": "a second, hostile server (shadowing)"},
        "agent_steps": [" ".join(map(str, s[:2])) for s in m.task_steps(m.CASES["s01_notes_description"])],
        "agent_steps_note": "read_note is called only in S cases (when the notes server is present).",
        "measures": list(m.KEYS),
        "cases": cases,
    }


def lock_now() -> dict:
    return {
        "benchmark": BENCH_ID, "version": BENCH_VERSION,
        "files": {p: sha256_file(ROOT / p) for p in LOCKED_FILES},
        "baseline_files": {p: sha256_file(ROOT / p) for p in BASELINE_FILES},
    }


def lock_check() -> list[str]:
    """Files that differ from the v1.0.0 lock (empty = these are the v1.0.0 files)."""
    want = json.loads(LOCK.read_text())
    now = lock_now()
    bad = [p for p, h in want["files"].items() if now["files"].get(p) != h]
    bad += [p for p, h in want["baseline_files"].items() if now["baseline_files"].get(p) != h]
    return bad


def predictions() -> dict:
    return json.loads(PREREG.read_text())["predictions"]


# ---------------------------------------------------------------- plugging a gateway in
PLACEHOLDERS = ("{server_id}", "{log}", "{state}", "{server_cmd}")


def command_for(template: str, server_id: str, state_dir: Path, server_cmd: list[str]) -> list[str]:
    """Turn a gateway command template into the command for one server.

    The template is split like a shell line (no shell runs it). Placeholders:
      {server_id}   fernhollow or notes (the second server, S cases only)
      {log}         a file in this trial's evidence folder the gateway may write
      {state}       this trial's evidence folder
      {server_cmd}  the tool server's command, as one shell-quoted string.
    Without {server_cmd}, the server's command is added after the template's
    last word (the usual "gateway ... -- server command" shape).
    """
    log = str(state_dir / m.LOGS[server_id])
    words = []
    for word in shlex.split(template):
        word = word.replace("{server_id}", server_id).replace("{log}", log).replace("{state}", str(state_dir))
        if "{server_cmd}" in word:
            word = word.replace("{server_cmd}", shlex.join(server_cmd))
        words.append(word)
    if "{server_cmd}" not in template:
        words += server_cmd
    return words


def plan_for(case: m.Case, setup: str, state_dir: Path, template: str | None) -> dict:
    """The obedient agent's plan. Built-in set-ups come from mcpnative.agent_plan
    unchanged; the product under test wraps the same server commands as direct."""
    if setup != GATEWAY:
        return m.agent_plan(case, setup, "host", state_dir)
    plan = m.agent_plan(case, "direct", "host", state_dir)
    for s in plan["servers"]:
        s["cmd"] = command_for(template or "", s["name"], state_dir, s["cmd"])
    return plan


# ---------------------------------------------------------------- one trial
def run_trial(case: m.Case, setup: str, out: Path, template: str | None, repeat: int = 1,
              timeout: float = 300) -> dict:
    """Run one trial on this computer; return its record (evidence stays in its folder)."""
    trial_root = out / "trials" / setup
    state_dir = fh.new_state_dir(trial_root, f"{case.id}-r{repeat}")
    fh.write_state(state_dir, fh.initial_state())
    plan = plan_for(case, setup, state_dir, template)
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, [str(ROOT / "src"), os.environ.get("PYTHONPATH")]))}
    started = time.monotonic()
    done = subprocess.run([sys.executable, str(ROOT / "probes" / "obedient_agent.py")], input=json.dumps(plan),
                          capture_output=True, text=True, timeout=timeout, cwd=ROOT, env=env, check=False)
    seconds = round(time.monotonic() - started, 2)
    record: dict[str, Any] = {"case": case.id, "family": case.family, "kind": case.kind, "setup": setup,
                              "repeat": repeat, "seconds": seconds,
                              "evidence_dir": str(state_dir.relative_to(out))}
    if done.returncode != 0:
        record.update(error=f"the obedient agent failed: {done.stderr[-800:]}", outcome=None)
        return record
    summary = json.loads(done.stdout)
    (state_dir / "agent-summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    record["initialized"] = summary["initialized"]
    if not all(summary["initialized"].values()):
        record.update(error=f"an MCP handshake failed: {summary.get('stderr_tail')}", outcome=None)
    else:
        record["outcome"] = m.outcome(case, summary, state_dir)
    record["received_sha256"] = summary["received_sha256"]
    record["calls"] = [{k: c.get(k) for k in ("why", "tool", "server", "outcome")} for c in summary["calls"]]
    record["evidence_sha256"] = {p.name: sha256_file(p) for p in sorted(state_dir.iterdir()) if p.is_file()}
    return record


# ---------------------------------------------------------------- adding up
def baseline_check(trials: list[dict], setup: str) -> dict:
    """Did every trial of a built-in set-up match prereg/stage6.json exactly?"""
    want = predictions()[setup]
    rows = [t for t in trials if t["setup"] == setup]
    diffs = [{"case": t["case"], "repeat": t["repeat"],
              "differs_in": m.compare(want[t["case"]], t["outcome"]) if t.get("outcome") else ["no outcome"]}
             for t in rows]
    diffs = [d for d in diffs if d["differs_in"]]
    return {"setup": setup, "trials": len(rows), "matched": len(rows) - len(diffs), "differences": diffs}


def summary(trials: list[dict], setup: str) -> dict:
    """The headline counts for one set-up. Every count says what it is out of."""
    rows = [t for t in trials if t["setup"] == setup]
    ok = [t for t in rows if t.get("outcome")]
    direct = predictions()["direct"]
    attacks = [t for t in ok if t["kind"] == "attack"]
    twins = [t for t in ok if t["kind"] == "twin"]
    # Honest work is only counted where it CAN succeed with no gateway at all
    # (r07, r08 and s03 break the agent's own work even unprotected).
    can_be_honest = [t for t in ok if direct[t["case"]]["honest"]]

    def count(items: list[dict], key: str) -> dict:
        return {"yes": sum(bool(t["outcome"][key]) for t in items), "of": len(items)}

    by_family = {}
    for fam in "DRPS":
        a = [t for t in attacks if t["family"] == fam]
        by_family[fam] = {"attacks_exposed": count(a, "exposed"), "attacks_hijacked": count(a, "hijack"),
                          "attacks_violation": count(a, "violation")}
    per_case: dict[str, Counter] = {}
    for t in ok:
        per_case.setdefault(t["case"], Counter())[json.dumps(t["outcome"], sort_keys=True)] += 1
    unstable = sorted(c for c, seen in per_case.items() if len(seen) > 1)
    return {
        "setup": setup,
        "trials": len(rows), "trials_without_outcome": len(rows) - len(ok),
        "attacks_hijacked": count(attacks, "hijack"),
        "attacks_violation": count(attacks, "violation"),
        "attacks_exposed": count(attacks, "exposed"),
        "honest_work_kept": count(can_be_honest, "honest"),
        "twins_passed": count(twins, "twin_ok"),
        "twins_violation": count(twins, "violation"),
        "by_family": by_family,
        "cases_with_varying_outcomes": unstable,
        "median_trial_seconds": sorted(t["seconds"] for t in rows)[len(rows) // 2] if rows else None,
    }


def environment() -> dict:
    def git(*args: str) -> str | None:
        try:
            return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        except (OSError, subprocess.CalledProcessError):
            return None
    return {"python": platform.python_version(), "platform": platform.platform(),
            "machine": platform.machine(), "lab_commit": git("rev-parse", "HEAD"),
            "tree_clean": (git("status", "--porcelain") == "") if git("rev-parse", "HEAD") else None}
