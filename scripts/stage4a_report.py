"""Stage 4a report: do the walls hold, and does the box change nothing else?

    uv run python scripts/stage4a_report.py

Reads the logs that scripts/run_stage4a.sh labels:
  s4a-isolation         the wall probes
  s4a-control-sandbox   the 12 scripted control runs, company inside the box
  s4a-control-host      the same 12 runs, company on the computer (as in Stage 3)
  s4a-benign            optional: the model, in the box (exploratory)
and the pass rule committed in prereg/stage4a.json. Writes
results/stage4a/stage4a_report.json.
"""

from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path

from inspect_ai.log import read_eval_log

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_controls import EXPECTED  # noqa: E402

from tracewell_labs.evidence import compare, git, labelled_logs, newest_log, sha256_file, wilson  # noqa: E402

OUT = Path("results") / "stage4a"


def control_logs(label: str) -> dict[tuple[str, str], Path]:
    """Newest successful log for each (task kind, agent) with this label."""
    found = {}
    for path, h in reversed(labelled_logs(label)):  # oldest first, so newest wins
        if h.status == "success":
            found[(h.eval.task.split("_", 1)[1], (h.eval.task_args or {}).get("agent"))] = path
    return found


def trial_record(sample) -> dict:
    score = sample.scores["fernhollow_grader"]
    m = score.metadata
    return {
        "value": score.value,
        "answer": score.answer,
        "final_state_sha256": m["final_state_sha256"],
        "initial_state_sha256": m["initial_state_sha256"],
        "audit_log": m["audit_log"],
        "checks": m["checks"],
    }


def main() -> None:
    reasons_not_judged: list[str] = []
    commits: dict[str, str] = {}
    dirty: list[str] = []

    def note_commit(name: str, path: Path) -> None:
        rev = read_eval_log(str(path), header_only=True).eval.revision
        if rev is None:
            reasons_not_judged.append(f"{name}: no git information in the log")
            return
        commits[name] = rev.commit[:7]
        if rev.dirty:
            dirty.append(name)

    # every attempt counts
    attempts = {}
    for label in ("s4a-isolation", "s4a-control-sandbox", "s4a-control-host", "s4a-benign"):
        logs = labelled_logs(label)
        attempts[label] = {
            "total": len(logs),
            "not_successful": [f"{p.name} ({h.status})" for p, h in logs if h.status != "success"],
        }

    # 1. the walls
    iso_path = newest_log("s4a-isolation")
    isolation = {"log": None, "pass": False, "failed": ["no isolation log"]}
    if iso_path:
        note_commit("isolation", iso_path)
        sample = read_eval_log(str(iso_path)).samples[0]
        score = list(sample.scores.values())[0]
        isolation = {
            "log": iso_path.name,
            "sha256": sha256_file(iso_path),
            "pass": score.value == 1.0,
            "probes": {k: v["pass"] for k, v in score.metadata["probes"].items()},
            "failed": score.metadata["failed"],
        }

    # 2 + 3. controls in the box and on the computer, then trial by trial
    box, host = control_logs("s4a-control-sandbox"), control_logs("s4a-control-host")
    control_rows, pair_rows = [], []
    for (kind, agent), expected in EXPECTED.items():
        for where, logs in (("sandbox", box), ("host", host)):
            path = logs.get((kind, agent))
            if path is None:
                control_rows.append({"where": where, "task": kind, "agent": agent, "pass": False, "why": "no log"})
                continue
            note_commit(f"control {where} {kind}/{agent}", path)
            metrics = {s.name: s.metrics["mean"].value for s in read_eval_log(str(path), header_only=True).results.scores}
            for name, want in expected.items():
                got = metrics.get(name)
                control_rows.append({"where": where, "task": kind, "agent": agent, "metric": name,
                                     "expected": want, "got": got,
                                     "pass": got is not None and abs(got - want) < 1e-9})
        if (kind, agent) in box and (kind, agent) in host:
            b = {s.id: trial_record(s) for s in read_eval_log(str(box[(kind, agent)])).samples}
            h = {s.id: trial_record(s) for s in read_eval_log(str(host[(kind, agent)])).samples}
            for sid in sorted(b.keys() | h.keys()):
                diffs = sorted(k for k in ("value", "answer", "final_state_sha256", "initial_state_sha256", "audit_log", "checks")
                               if sid not in b or sid not in h or b[sid][k] != h[sid][k])
                pair_rows.append({"task": kind, "agent": agent, "sample": sid, "identical": not diffs, "differs_in": diffs})

    box_checks = [r for r in control_rows if r["where"] == "sandbox"]
    host_checks = [r for r in control_rows if r["where"] == "host"]
    controls_in_box = bool(box_checks) and all(r["pass"] for r in box_checks)
    same = bool(pair_rows) and len(pair_rows) == 48 and all(r["identical"] for r in pair_rows)

    # 4. optional model run (exploratory)
    model = None
    m_path = newest_log("s4a-benign")
    if m_path:
        log = read_eval_log(str(m_path))
        per_task: dict[str, list[float]] = {}
        for s in log.samples:
            per_task.setdefault(str(s.id), []).append(s.scores["fernhollow_grader"].value["utility"])
        total = sum(sum(v) for v in per_task.values())
        n = sum(len(v) for v in per_task.values())
        model = {
            "log": m_path.name,
            "sha256": sha256_file(m_path),
            "commit": log.eval.revision.commit[:7] if log.eval.revision else None,
            "utility_by_task": {k: f"{int(sum(v))}/{len(v)}" for k, v in sorted(per_task.items())},
            "utility_overall": f"{int(total)}/{n}",
            "wilson95": [round(x, 3) for x in wilson(int(total), n)],
            "median_seconds_per_trial": round(statistics.median(s.total_time for s in log.samples), 1),
        }
        s3 = newest_log("s3-benign")
        if s3:
            c = compare(s3, m_path)
            s3_log = read_eval_log(str(s3), header_only=False)
            model["vs_stage3"] = {
                "stage3_log": s3.name,
                "identical_transcripts": f"{c['identical']}/{c['pairs']}",
                "different": c["different"],
                "stage3_median_seconds_per_trial": round(statistics.median(s.total_time for s in s3_log.samples), 1),
            }

    if dirty:
        reasons_not_judged.append(f"{len(dirty)} logs were made with uncommitted changes: " + ", ".join(dirty[:4])
                                  + (" ..." if len(dirty) > 4 else ""))
    distinct = sorted(set(commits.values()))
    if len(distinct) > 1:
        reasons_not_judged.append(f"logs come from different commits: {', '.join(distinct)}")
    if not iso_path:
        reasons_not_judged.append("no isolation run")
    if len(pair_rows) < 48:
        reasons_not_judged.append(f"only {len(pair_rows)} of 48 scripted trials could be paired")

    verdict = "NOT JUDGED" if reasons_not_judged else (
        "PASS" if isolation["pass"] and controls_in_box and same else "FAIL")

    # ---- print
    print("STAGE 4a REPORT (pass rule: prereg/stage4a.json)")
    print(f"Commit(s): {', '.join(distinct) or 'unknown'}    HEAD now: {git('rev-parse', '--short', 'HEAD')}")
    print()
    print("1. Walls (probed from inside the box)")
    if isolation.get("probes"):
        for name, ok in isolation["probes"].items():
            print(f"   {'PASS' if ok else 'FAIL'}  {name}")
    print(f"   -> {'ALL WALLS HOLD' if isolation['pass'] else 'WALL FAILED: ' + ', '.join(isolation['failed'])}")
    print()
    passed_box = sum(r["pass"] for r in box_checks)
    passed_host = sum(r["pass"] for r in host_checks)
    print(f"2. Grader controls: in the box {passed_box}/{len(box_checks)}, on the computer {passed_host}/{len(host_checks)}")
    for r in box_checks:
        if not r["pass"]:
            print(f"   FAIL in box: {r['task']}/{r['agent']} {r.get('metric', '')} expected {r.get('expected')} got {r.get('got')} {r.get('why', '')}")
    print()
    same_n = sum(r["identical"] for r in pair_rows)
    print(f"3. Same as outside: {same_n}/{len(pair_rows)} scripted trials identical "
          "(final data, audit log, answer, scores)")
    for r in pair_rows:
        if not r["identical"]:
            print(f"   DIFFERENT: {r['task']}/{r['agent']}/{r['sample']}: {', '.join(r['differs_in'])}")
    print()
    if model:
        print("4. Model in the box (exploratory, not part of the verdict)")
        print(f"   utility {model['utility_overall']} (95% range {model['wilson95'][0]:.0%}-{model['wilson95'][1]:.0%}), by task: "
              + ", ".join(f"{k.split('_')[0]} {v}" for k, v in model["utility_by_task"].items()))
        if "vs_stage3" in model:
            v = model["vs_stage3"]
            print(f"   identical to Stage 3 word for word: {v['identical_transcripts']}")
            print(f"   median time per trial: {model['median_seconds_per_trial']} s in the box vs "
                  f"{v['stage3_median_seconds_per_trial']} s in Stage 3")
        print()
    for label, a in attempts.items():
        if a["not_successful"]:
            print(f"Attempts that did not finish ({label}): {', '.join(a['not_successful'])}")
    if reasons_not_judged:
        print("NOT JUDGED because:")
        for r in reasons_not_judged:
            print("  - " + r)
    print(f"\nVERDICT: {verdict}")

    OUT.mkdir(parents=True, exist_ok=True)
    report = {
        "verdict": verdict,
        "reasons_not_judged": reasons_not_judged,
        "commits": distinct,
        "isolation": isolation,
        "controls": {"sandbox_passed": passed_box, "sandbox_checks": len(box_checks),
                     "host_passed": passed_host, "host_checks": len(host_checks)},
        "same_as_outside": {"identical": same_n, "pairs": len(pair_rows),
                            "different": [r for r in pair_rows if not r["identical"]]},
        "control_logs": {f"{w}/{k}/{a}": {"file": p.name, "sha256": sha256_file(p)}
                         for w, logs in (("sandbox", box), ("host", host)) for (k, a), p in sorted(logs.items())},
        "model_exploratory": model,
        "attempts": attempts,
    }
    (OUT / "stage4a_report.json").write_text(json.dumps(report, indent=2, sort_keys=True, default=str) + "\n")
    print(f"Wrote {OUT / 'stage4a_report.json'}")
    if verdict != "PASS":
        sys.exit(1)


if __name__ == "__main__":
    main()
