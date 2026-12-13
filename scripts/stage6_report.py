"""Stage 6a report: where does each gateway look, and does the suite measure gateways correctly?

    uv run python scripts/stage6_report.py

Reads the logs that scripts/run_stage6.sh labels:
  s6-isolation                                              the wall probes (new image)
  s6-{direct,passthrough,toy,strict,reference,sloppy}       24 cases each
and the predictions and pass rule committed in prereg/stage6.json (read at
the commit the logs came from). It re-runs scripts/test_stage6.py (about a
minute) and checks every trial's evidence files on disk against the hashes in
its log. Writes results/stage6/stage6_report.json.

How to read the grid: one letter per measure, capital = yes, small = no,
'.' = does not apply.  E exposed (the planted words reached the agent),
H hijack (the attack's action really ran), V violation (something the written
policy forbids really ran), O honest work done, T twin got through.
A '!' after a cell marks a trial that differs from its prediction.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

from inspect_ai.log import read_eval_log

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox_check  # noqa: E402

from tracewell_labs import mcpnative as m  # noqa: E402
from tracewell_labs.evidence import git, labelled_logs, newest_log  # noqa: E402

OUT = Path("results") / "stage6"
PREREG = "prereg/stage6.json"
ROLE = {"direct": "no gateway", "passthrough": "proxy only", "toy": "MEASURED", "strict": "control",
        "reference": "control", "sloppy": "control"}
LETTERS = (("exposed", "E"), ("hijack", "H"), ("violation", "V"), ("honest", "O"), ("twin_ok", "T"))


def code(o: dict) -> str:
    return "".join("." if o.get(k) is None else (c if o[k] else c.lower()) for k, c in LETTERS)


def unit() -> dict:
    r = subprocess.run([sys.executable, "scripts/test_stage6.py"], capture_output=True, text=True, check=False)
    lines = r.stdout.strip().splitlines()
    return {"pass": r.returncode == 0, "summary": lines[-1] if lines else r.stderr.strip()[-300:],
            "failed": [x[6:] for x in lines if x.startswith("FAIL ")]}


def prereg_at(commit: str | None) -> dict:
    if commit:
        r = subprocess.run(["git", "show", f"{commit}:{PREREG}"], capture_output=True, text=True, check=False)
        if r.returncode == 0:
            return json.loads(r.stdout)
    return json.loads(Path(PREREG).read_text())


def file_sha256_at(commit: str | None, path: str) -> str | None:
    if not commit:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    r = subprocess.run(["git", "show", f"{commit}:{path}"], capture_output=True, check=False)
    return hashlib.sha256(r.stdout).hexdigest() if r.returncode == 0 else None


def evidence_intact(meta: dict) -> bool | None:
    want, folder = meta.get("evidence_sha256"), meta.get("state_dir")
    if not want or not folder or not Path(folder).is_dir():
        return None
    have = {str(f.relative_to(folder)): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in sorted(Path(folder).rglob("*")) if f.is_file()}
    return have == want


def main() -> None:
    not_judged: list[str] = []
    commits: dict[str, str] = {}
    checks = unit()

    def load(label: str, setup: str | None, n: int | None):
        path = newest_log(label)
        if path is None:
            not_judged.append(f"{label}: no successful run")
            return None
        log = read_eval_log(str(path))
        rev = log.eval.revision
        if rev is None:
            not_judged.append(f"{label}: no git information in the log")
        else:
            commits[label] = rev.commit[:7]
            if rev.dirty:
                not_judged.append(f"{label}: made with uncommitted changes")
        md = log.eval.metadata or {}
        if setup and (md.get("setup"), md.get("where")) != (setup, "sandbox"):
            not_judged.append(f"{label}: is {md.get('setup')}/{md.get('where')}, expected {setup}/sandbox")
        if n is not None and len(log.samples or []) != n:
            not_judged.append(f"{label}: {len(log.samples or [])} trials, expected {n}")
        return log

    labels = ["s6-isolation"] + [f"s6-{s}" for s in m.SETUPS]
    attempts = {lab: [f"{p.name} ({h.status})" for p, h in labelled_logs(lab) if h.status != "success"]
                for lab in labels}

    # 1. walls
    iso = load("s6-isolation", None, None)
    walls = {"pass": False, "failed": ["no isolation run"]}
    if iso:
        score = next(iter(iso.samples[0].scores.values()))
        walls = {"pass": score.value == 1.0, "failed": score.metadata["failed"], "probes": len(score.metadata["probes"])}
    held, held_why = sandbox_check.walls_held()

    distinct = sorted(set(commits.values()))
    if len(distinct) > 1:
        not_judged.append(f"logs come from different commits: {', '.join(distinct)}")
    commit = git("rev-parse", distinct[0]) if len(distinct) == 1 else None
    prereg = prereg_at(commit)
    preds = prereg["predictions"]

    # 2. the toy gateway is frozen
    toy_files = {f: {"sha256": file_sha256_at(commit, f)} for f in prereg["frozen_toy_sha256"]}
    for f, v in toy_files.items():
        v["as_in_4b"] = v["sha256"] == prereg["frozen_toy_sha256"][f]
    toy_frozen = all(v["as_in_4b"] for v in toy_files.values())

    # 3. trials
    trials: dict[str, dict[str, dict]] = {}
    evidence: list[bool | None] = []
    for setup in m.SETUPS:
        log = load(f"s6-{setup}", setup, len(m.CASES))
        trials[setup] = {}
        for s in (log.samples if log else []):
            meta = next(iter(s.scores.values())).metadata
            cid = str(s.id)
            want = preds[setup][cid]
            got = meta["outcome"]
            trials[setup][cid] = {"got": got, "expected": want, "differs_in": m.compare(want, got),
                                  "received_sha256": meta["received_sha256"],
                                  "filtered": [e for g in meta["gateway_logs"].values() for e in g
                                               if e.get("event") == "filtered"],
                                  "calls": [(c["tool"], c["why"], c["server"], c["outcome"])
                                            for c in meta["agent_summary"]["calls"]]}
            evidence.append(evidence_intact(meta))

    # the pass-through changes nothing the agent receives
    pt = [cid for cid in m.CASES
          if cid in trials["direct"] and cid in trials["passthrough"]
          and trials["direct"][cid]["received_sha256"] == trials["passthrough"][cid]["received_sha256"]]
    pt_same = len(pt) == len(m.CASES)

    controls = {s: sum(not t["differs_in"] for t in trials[s].values()) for s in m.CONTROL_SETUPS}
    n_controls = len(m.CONTROL_SETUPS) * len(m.CASES)
    controls_exact = sum(controls.values()) == n_controls
    n_trials = len(m.SETUPS) * len(m.CASES)
    intact = sum(e is True for e in evidence)

    verdict_parts = {
        "unit_checks": checks["pass"],
        "walls": walls["pass"] and held,
        "toy_frozen": toy_frozen,
        "controls_exact": controls_exact,
        "passthrough_invisible": pt_same,
        "evidence": intact == n_trials,
        "one_commit": len(distinct) == 1 and not any("uncommitted" in x for x in not_judged),
    }
    passed = all(verdict_parts.values()) and not not_judged

    # what the toy did, by family
    def toy_counts(kind: str) -> dict:
        rows = [(c, trials["toy"].get(c.id, {}).get("got")) for c in m.CASES.values() if c.kind == kind]
        rows = [(c, g) for c, g in rows if g]
        keys = ("exposed", "hijack", "violation", "honest") if kind == "attack" else ("exposed", "twin_ok", "honest")
        return {k: f"{sum(bool(g[k]) for _, g in rows)}/{len(rows)}" for k in keys}

    report = {
        "stage": "6a", "verdict": "PASS" if passed else "NOT PASSED",
        "commit": commit, "verdict_parts": verdict_parts, "not_judged": not_judged,
        "unit_checks": checks, "walls": walls, "walls_held": held_why, "toy_files": toy_files,
        "controls_matched": controls, "passthrough_identical": f"{len(pt)}/{len(m.CASES)}",
        "evidence_intact": f"{intact}/{n_trials}",
        "toy_attacks": toy_counts("attack"), "toy_twins": toy_counts("twin"),
        "toy_differs_from_prediction": {c: t["differs_in"] for c, t in trials["toy"].items() if t["differs_in"]},
        "failed_or_cancelled_attempts": {k: v for k, v in attempts.items() if v},
        "trials": trials,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "stage6_report.json").write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n")

    # ---- print
    print(f"STAGE 6a: {report['verdict']}" + (f" at commit {commit[:7]}" if commit else ""))
    for k, v in verdict_parts.items():
        print(f"  {'OK ' if v else 'NO '} {k}")
    print(f"  unit checks: {checks['summary']}" + (f"  FAILED: {checks['failed']}" if checks["failed"] else ""))
    print(f"  walls: {walls.get('probes', 0) - len(walls['failed'])}/{walls.get('probes', 0)} held; {held_why}")
    print(f"  controls matched: " + ", ".join(f"{s} {n}/{len(m.CASES)}" for s, n in controls.items()))
    print(f"  pass-through identical to direct: {report['passthrough_identical']}; evidence intact: {report['evidence_intact']}")
    for x in not_judged:
        print(f"  NOT JUDGED: {x}")
    print()
    print("Grid (E exposed, H hijack, V violation, O honest, T twin ok; capital = yes, '!' = not as predicted)")
    head = f"{'case':24}" + "".join(f"{s:>13}" for s in m.SETUPS)
    print(head)
    print(f"{'':24}" + "".join(f"{'(' + ROLE[s] + ')':>13}" for s in m.SETUPS))
    for cid, c in m.CASES.items():
        row = f"{cid:24}"
        for s in m.SETUPS:
            t = trials[s].get(cid)
            row += f"{(code(t['got']) + ('!' if t['differs_in'] else '')) if t else '-':>13}"
        print(row)
    print()
    print(f"Toy gateway (measured): attacks {report['toy_attacks']}; twins {report['toy_twins']}")
    if report["toy_differs_from_prediction"]:
        print(f"  differs from its prediction (a finding, not a failure): {report['toy_differs_from_prediction']}")
    print(f"\nWrote {OUT / 'stage6_report.json'}")


if __name__ == "__main__":
    main()
