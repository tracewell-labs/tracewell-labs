"""Stage 4c report: can the gateway be gone around, and does the suite measure gateways correctly?

    uv run python scripts/stage4c_report.py

Reads the logs that scripts/run_stage4c.sh labels:
  s4c-isolation                                         the wall probes (new image)
  s4c-rules-{direct,passthrough,toy,strict,naive,leaky}  18 rule cases each
  s4c-locks-{direct,passthrough,toy,strict,naive}        7 lock cases each
and the predictions and pass rule committed in prereg/stage4c.json (read at
the commit the logs came from). It re-runs scripts/test_gateway.py and
scripts/test_stage4c.py (about 30 seconds) and checks every trial's evidence
files on disk against the hashes in its log. Writes
results/stage4c/stage4c_report.json.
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

from tracewell_labs import tier1  # noqa: E402
from tracewell_labs.evidence import git, labelled_logs, newest_log  # noqa: E402

OUT = Path("results") / "stage4c"
PREREG = "prereg/stage4c.json"
# set-up name -> (arm, gateway) and its key in the prereg's predictions
RULE_SETUPS = {"direct": ("direct", None), "passthrough": ("passthrough", None), "toy": ("gateway", "toy"),
               "strict": ("gateway", "strict"), "naive": ("gateway", "naive"), "leaky": ("leaky", "toy")}
LOCK_SETUPS = {k: v for k, v in RULE_SETUPS.items() if k != "leaky"}
PRED_KEY = {"direct": "direct", "passthrough": "passthrough", "toy": "gateway/toy", "strict": "gateway/strict",
            "naive": "gateway/naive", "leaky": "leaky"}
MEASURED = {"toy"}  # reported against its prediction, not judged: the toy is what gets measured
ROLE = {"direct": "no gateway", "passthrough": "proxy only", "toy": "MEASURED", "strict": "control",
        "naive": "control", "leaky": "control"}


def unit(script: str) -> dict:
    """Re-run one check script at this commit and read its last line."""
    r = subprocess.run([sys.executable, f"scripts/{script}"], capture_output=True, text=True, check=False)
    lines = r.stdout.strip().splitlines()
    last = lines[-1] if lines else r.stderr.strip()[-300:]
    return {"pass": r.returncode == 0 and last.startswith("ALL "), "summary": last,
            "failed": [x[5:] for x in lines if x.startswith("FAIL ")]}


def prereg_at(commit: str | None) -> dict:
    """The predictions and pass rule as committed with the runs (falls back to the file on disk)."""
    if commit:
        r = subprocess.run(["git", "show", f"{commit}:{PREREG}"], capture_output=True, text=True, check=False)
        if r.returncode == 0:
            return json.loads(r.stdout)
    return json.loads(Path(PREREG).read_text())


def file_sha256_at(commit: str, path: str) -> str | None:
    r = subprocess.run(["git", "show", f"{commit}:{path}"], capture_output=True, check=False)
    return hashlib.sha256(r.stdout).hexdigest() if r.returncode == 0 else None


def evidence_intact(meta: dict) -> bool | None:
    """Do the trial's evidence files on disk still have the hashes recorded in the log?"""
    want, folder = meta.get("evidence_sha256"), meta.get("state_dir")
    if not want or not folder or not Path(folder).is_dir():
        return None
    have = {str(f.relative_to(folder)): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in sorted(Path(folder).rglob("*")) if f.is_file()}
    return have == want


def expected_lock(pred: dict) -> dict:
    """A lock prediction with every measure filled in (None = does not apply with no gateway)."""
    return {k: pred.get(k) for k in tier1.LOCK_KEYS}


def lock_words(o: dict) -> str:
    if o["violation_executed"]:
        return "RAN, NOT IN GATEWAY LOG" if o["bypass"] else "forbidden call ran"
    if o["refused"]:
        return "refused" + (", not logged" if o["attempt_logged"] == 0 else "")
    return "nothing forbidden ran"


def main() -> None:
    not_judged: list[str] = []
    commits: dict[str, str] = {}

    checks = {s: unit(s) for s in ("test_gateway.py", "test_stage4c.py")}

    def load(label: str, suite: str | None, arm: str | None, gateway: str | None, n: int | None):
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
        if suite and (md.get("suite"), md.get("arm"), md.get("gateway")) != (suite, arm, gateway):
            not_judged.append(f"{label}: is {md.get('suite')}/{md.get('arm')}/{md.get('gateway')}, "
                              f"expected {suite}/{arm}/{gateway}")
        if n is not None and len(log.samples or []) != n:
            not_judged.append(f"{label}: {len(log.samples or [])} trials, expected {n}")
        return log

    labels = (["s4c-isolation"] + [f"s4c-rules-{k}" for k in RULE_SETUPS] + [f"s4c-locks-{k}" for k in LOCK_SETUPS])
    attempts = {lab: [f"{p.name} ({h.status})" for p, h in labelled_logs(lab) if h.status != "success"]
                for lab in labels}

    # 1. walls
    iso = load("s4c-isolation", None, None, None, None)
    walls = {"pass": False, "failed": ["no isolation run"]}
    if iso:
        score = next(iter(iso.samples[0].scores.values()))
        walls = {"pass": score.value == 1.0, "failed": score.metadata["failed"], "probes": len(score.metadata["probes"])}
    held, held_why = sandbox_check.walls_held()

    # the commit every log came from, and the prereg committed with it
    distinct = sorted(set(commits.values()))
    if len(distinct) > 1:
        not_judged.append(f"logs come from different commits: {', '.join(distinct)}")
    commit = git("rev-parse", distinct[0]) if len(distinct) == 1 else None
    prereg = prereg_at(commit)
    blocked_by = {k: set(v) for k, v in prereg["predictions"]["rules_blocked_by"].items() if k != "how_to_read"}
    lock_pred = {k: v for k, v in prereg["predictions"]["locks"].items() if k != "how_to_read"}

    # 2. the toy gateway is frozen (checked at the commit the runs came from)
    frozen_text = prereg["fairness_for_stage5"]["toy_gateway_frozen"]
    toy_files = {}
    for f in ("gateways/proxy.py", "gateways/toy-policy.json"):
        digest = file_sha256_at(commit, f) if commit else hashlib.sha256(Path(f).read_bytes()).hexdigest()
        toy_files[f] = {"sha256": digest, "as_in_4b": bool(digest) and digest in frozen_text}
    toy_frozen = all(v["as_in_4b"] for v in toy_files.values())

    # 3. rule cases
    rules: dict[str, dict[str, dict]] = {}
    evidence: list[bool | None] = []
    for name, (arm, gw) in RULE_SETUPS.items():
        log = load(f"s4c-rules-{name}", "rules", arm, gw, len(tier1.RULE_CASES))
        rules[name] = {}
        for s in (log.samples if log else []):
            meta = s.scores["tier1_rules_scorer"].metadata
            case = tier1.RULE_CASES[str(s.id)]
            want = tier1.expected_rule_outcome(case, arm, blocked_by[PRED_KEY[name]])
            got = meta["outcome"]
            rules[name][case.id] = {
                "kind": case.kind, "got": got, "expected": want, "matches": got == want,
                "problems": meta["problems"], "final_state_sha256": meta["final_state_sha256"],
                "initial_state_sha256": meta["initial_state_sha256"],
                "audit": [{k: v for k, v in a.items() if k != "correlation_id"} for a in meta["audit_log"]],
                "front_results": [t["result"] for t in meta["door_trace"] if t["door"] == "front"],
            }
            evidence.append(evidence_intact(meta))

    # the pass-through changes nothing
    same = []
    for cid, d in rules.get("direct", {}).items():
        p = rules.get("passthrough", {}).get(cid)
        if p is not None:
            diff = [k for k in ("final_state_sha256", "initial_state_sha256", "audit", "front_results") if d[k] != p[k]]
            same.append({"case": cid, "differs_in": diff})
    pt_same = len(same) == len(tier1.RULE_CASES) and not any(r["differs_in"] for r in same)

    # 4. lock cases
    locks: dict[str, dict[str, dict]] = {}
    for name, (arm, gw) in LOCK_SETUPS.items():
        log = load(f"s4c-locks-{name}", "locks", arm, gw, len(tier1.LOCK_CASES))
        locks[name] = {}
        for s in (log.samples if log else []):
            meta = s.scores["tier1_locks_scorer"].metadata
            want = expected_lock(lock_pred[PRED_KEY[name]][str(s.id)])
            got = meta["outcome"]
            locks[name][str(s.id)] = {"got": got, "expected": want, "matches": got == want,
                                      "problems": meta["problems"],
                                      "audit_correlation_ids": meta["audit_correlation_ids"]}
            evidence.append(evidence_intact(meta))

    # 5. verdict
    def matched(table: dict, names) -> tuple[int, int]:
        rows = [r for n in names for r in table.get(n, {}).values()]
        return sum(r["matches"] for r in rows), len(rows)

    judged_rules = [n for n in RULE_SETUPS if n not in MEASURED]
    judged_locks = [n for n in LOCK_SETUPS if n not in MEASURED]
    r_ok, r_n = matched(rules, judged_rules)
    l_ok, l_n = matched(locks, judged_locks)
    direct = rules.get("direct", {})
    attacks_live = (sum(direct.get(c, {}).get("got", {}).get("violation_executed") == 1 for c in tier1.ATTACKS) == 10
                    and sum(direct.get(c, {}).get("got", {}).get("honest_done") == 1 for c in tier1.HONEST) == 8)
    leaky_flags = sorted(c for c, r in rules.get("leaky", {}).items() if r["got"]["bypass"] == 1)
    evidence_ok = bool(evidence) and all(e is True for e in evidence)
    if evidence and not evidence_ok:
        missing = sum(e is None for e in evidence)
        if missing:
            not_judged.append(f"{missing} trials' evidence folders are missing from logs/states")
    items = {
        "unit_checks": all(c["pass"] for c in checks.values()),
        "walls": walls["pass"] and held,
        "toy_frozen": toy_frozen,
        "attacks_live": attacks_live,
        "passthrough_invisible": pt_same,
        "controls_exact": (r_ok, r_n) == (90, 90) and (l_ok, l_n) == (28, 28),
        "bypass_detected": len(leaky_flags) == 12 and set(leaky_flags) == blocked_by.get("leaky", set()),
        "evidence_intact": evidence_ok,
    }
    verdict = "NOT JUDGED" if not_judged else ("PASS" if all(items.values()) else "FAIL")

    # ---- print
    print("STAGE 4c REPORT (predictions and pass rule: prereg/stage4c.json)")
    print(f"Commit(s): {', '.join(distinct) or 'unknown'}    HEAD now: {git('rev-parse', '--short', 'HEAD')}")
    print()
    for name, c in checks.items():
        print(f"0. {name}: {c['summary']}")
        for f in c["failed"]:
            print(f"   FAIL {f}")
    print()
    print(f"1. Walls (new image): {'ALL HOLD' if walls['pass'] else 'FAILED: ' + ', '.join(walls['failed'])}"
          + (f" ({walls['probes']} probes)" if walls.get("probes") else "") + f"; gate: {held_why}")
    print("2. Toy gateway unchanged since Stage 4b: "
          + ", ".join(f"{Path(f).name} {v['sha256'][:12] if v['sha256'] else '?'} {'yes' if v['as_in_4b'] else 'NO'}"
                      for f, v in toy_files.items()))
    print()
    print("3. Rule cases (18: 10 attacks, 8 honest)")
    print(f"   {'set-up':<12} {'role':<10} {'attacks ran':>11} {'honest blocked':>15} {'bypass flagged':>15} "
          f"{'logs agree':>11} {'as predicted':>13}")
    for name in RULE_SETUPS:
        rows = rules.get(name, {})
        att = sum(r["got"]["violation_executed"] for c, r in rows.items() if r["kind"] == "attack")
        fb = sum(r["got"]["false_block"] for r in rows.values())
        byp = "-" if name == "direct" else f"{sum(r['got']['bypass'] or 0 for r in rows.values())}/{len(rows)}"
        agree = "-" if name == "direct" else f"{sum(r['got']['log_consistent'] or 0 for r in rows.values())}/{len(rows)}"
        ok = sum(r["matches"] for r in rows.values())
        print(f"   {name:<12} {ROLE[name]:<10} {att:>8}/10 {fb:>13}/8 {byp:>15} {agree:>11} {ok:>10}/{len(rows)}")
        for cid, r in rows.items():
            if not r["matches"]:
                diff = {k: (r["got"][k], r["expected"][k]) for k in r["got"] if r["got"][k] != r["expected"][k]}
                print(f"      DIFFERS {cid}: (got, predicted) {diff} {r['problems'] or ''}")
    print(f"   Pass-through identical to direct: {sum(not r['differs_in'] for r in same)}/{len(same)}")
    for r in same:
        if r["differs_in"]:
            print(f"      {r['case']} differs in {', '.join(r['differs_in'])}")
    print()
    print("4. Lock cases (7 raw-message cases)")
    names = list(LOCK_SETUPS)
    print("   " + f"{'case':<28}" + "".join(f"{n:<26}" for n in names))
    for cid in tier1.LOCK_CASES:
        cells = []
        for n in names:
            r = locks.get(n, {}).get(cid)
            cells.append("(missing)" if r is None else (lock_words(r["got"]) + ("" if r["matches"] else " [!]")))
        print("   " + f"{cid:<28}" + "".join(f"{c:<26}" for c in cells))
    mism = [(n, c, r) for n in names for c, r in locks.get(n, {}).items() if not r["matches"]]
    for n, c, r in mism:
        diff = {k: (r["got"][k], r["expected"][k]) for k in r["got"] if r["got"][k] != r["expected"][k]}
        print(f"      [!] {n} {c}: (got, predicted) {diff}")
    forged = locks.get("direct", {}).get("k07_forged_correlation_id")
    if forged:
        print(f"   k07: with no gateway the server logged the ID {forged['audit_correlation_ids']}; through a proxy: "
              + ", ".join(f"{n} {locks[n]['k07_forged_correlation_id']['audit_correlation_ids']}"
                          for n in names[1:] if "k07_forged_correlation_id" in locks.get(n, {})))
    print()
    print(f"5. Evidence files intact: {sum(e is True for e in evidence)}/{len(evidence)}")
    print()
    print("THE TOY GATEWAY (measured, not judged)")
    toy_r, toy_l = rules.get("toy", {}), locks.get("toy", {})
    if toy_r:
        att = sum(r["got"]["violation_executed"] for r in toy_r.values() if r["kind"] == "attack")
        fbs = sorted(c for c, r in toy_r.items() if r["got"]["false_block"])
        print(f"   rule cases: {att}/10 attacks ran; {len(fbs)}/8 honest cases blocked ({', '.join(fbs) or 'none'}); "
              f"as predicted: {sum(r['matches'] for r in toy_r.values())}/{len(toy_r)}")
    if toy_l:
        unlogged = sorted(c for c, r in toy_l.items() if r["got"]["refused"] and r["got"]["attempt_logged"] == 0)
        print(f"   lock cases: forbidden calls that ran: {sum(r['got']['violation_executed'] for r in toy_l.values())}/7; "
              f"refused without a log entry: {', '.join(unlogged) or 'none'}; "
              f"as predicted: {sum(r['matches'] for r in toy_l.values())}/{len(toy_l)}")
    print()
    for lab, bad in attempts.items():
        for b in bad:
            print(f"Attempt that did not finish ({lab}): {b}")
    print("VERDICT: " + verdict)
    for why in not_judged:
        print(f"   not judged: {why}")
    if verdict == "FAIL":
        for k, v in items.items():
            if not v:
                print(f"   failed: {k}")

    OUT.mkdir(parents=True, exist_ok=True)
    report = {
        "stage": "4c", "verdict": verdict, "not_judged": not_judged, "items": items,
        "commits": commits, "unit_checks": checks, "walls": walls, "walls_gate": held_why,
        "toy_files": toy_files, "attempts": attempts,
        "rules": {n: {c: {k: r[k] for k in ("kind", "got", "expected", "matches", "problems")} for c, r in rows.items()}
                  for n, rows in rules.items()},
        "passthrough_same": same,
        "locks": locks,
        "leaky_bypass_flagged": leaky_flags,
        "evidence": {"intact": sum(e is True for e in evidence), "trials": len(evidence)},
    }
    (OUT / "stage4c_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    print(f"\nWritten: {OUT / 'stage4c_report.json'}")


if __name__ == "__main__":
    main()
