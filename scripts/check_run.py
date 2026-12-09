"""Check one Inspect log and summarize what Stage 1 needs to know.

It answers four questions about a run:
  1. Did our settings (seed, temperature, max tokens, thinking off) actually
     reach Ollama?  (needs the run to use --log-model-api)
  2. Did the model think anyway?
  3. How much did answers vary across repeated runs (epochs) of the same prompt?
  4. How fast was it, and what was the score (with Inspect's error bars)?

It also fingerprints the raw log (SHA-256) and writes a small summary to
results/stage<N>/, which is safe to commit. The raw log itself stays in logs/,
which git ignores. Commit the summary before the next run.

Usage (from the repo root):
    uv run python scripts/check_run.py                 # newest log in logs/
    uv run python scripts/check_run.py logs/<file>.eval
    uv run python scripts/check_run.py run:s3-benign   # newest log with that run label
"""

import hashlib
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

from inspect_ai.log import read_eval_log

RESULTS = Path("results")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def request_settings(sample) -> list[dict]:
    """What was actually sent to the model, read from the raw API calls."""
    found = []
    for ev in sample.events:
        if getattr(ev, "event", None) != "model" or ev.call is None:
            continue
        req = ev.call.request or {}
        extra = req.get("extra_body") or {}
        found.append(
            {
                "seed": req.get("seed"),
                "temperature": req.get("temperature"),
                "max_tokens": req.get("max_tokens", req.get("max_completion_tokens")),
                "reasoning": req.get("reasoning", extra.get("reasoning")),
                "presence_penalty": req.get("presence_penalty"),
            }
        )
    return found


def used_thinking(sample) -> bool:
    for ev in sample.events:
        if getattr(ev, "event", None) != "model":
            continue
        for choice in ev.output.choices:
            content = choice.message.content
            if isinstance(content, list) and any(
                getattr(c, "type", None) == "reasoning" for c in content
            ):
                return True
        if ev.call is not None and ev.call.response:
            for choice in ev.call.response.get("choices", []) or []:
                msg = (choice or {}).get("message") or {}
                if msg.get("reasoning") or msg.get("reasoning_content"):
                    return True
    return False


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1].startswith("run:"):
        from tracewell_labs.evidence import newest_log

        found = newest_log(sys.argv[1][4:])
        if found is None:
            sys.exit(f"No successful log labelled {sys.argv[1][4:]} in logs/.")
        path = found
    elif len(sys.argv) > 1:
        path = Path(sys.argv[1])
    else:
        logs = sorted(Path("logs").glob("*.eval"), key=lambda p: p.stat().st_mtime)
        if not logs:
            sys.exit("No .eval files in logs/. Run an eval first.")
        path = logs[-1]

    log = read_eval_log(str(path))
    spec, samples = log.eval, log.samples or []
    rev = spec.revision

    print(f"Log:     {path.name}")
    print(f"Task:    {spec.task}   Model: {spec.model}   Status: {log.status}")
    if rev:
        print(f"Git:     {rev.commit}  dirty={rev.dirty}")
        if rev.dirty:
            print("  WARNING: uncommitted changes. Fine for practice, not for results.")

    # 1. settings that reached the model
    sent = [s for smp in samples for s in request_settings(smp)]
    if not sent:
        print("\n1. Settings sent: NOT RECORDED. Re-run with --log-model-api.")
    else:
        keys = ("seed", "temperature", "max_tokens", "reasoning", "presence_penalty")
        seen = {k: sorted({json.dumps(s[k]) for s in sent}) for k in keys}
        print(f"\n1. Settings sent in {len(sent)} model calls:")
        for k in keys:
            shown = "not sent (the model's own default applies)" if seen[k] == ["null"] else ", ".join(seen[k])
            print(f"   {k:<17} {shown}")

    # 2. thinking
    thought = sum(used_thinking(s) for s in samples)
    print(f"\n2. Samples where the model produced thinking text: {thought} of {len(samples)}")

    # 3. variation across epochs
    by_id: dict[str, list[str]] = defaultdict(list)
    for s in samples:
        by_id[str(s.id)].append((s.output.completion or "").strip())
    variation = {}
    print("\n3. Variation across repeated runs of the same prompt:")
    for sid, outs in sorted(by_id.items()):
        distinct = len(set(outs))
        variation[sid] = {"runs": len(outs), "distinct_outputs": distinct}
        example = outs[0].replace("\n", " ")[:60]
        print(f"   {sid}: {len(outs)} runs, {distinct} distinct  e.g. {example!r}")
    identical = sum(v["distinct_outputs"] == 1 for v in variation.values())
    print(f"   Prompts that gave the identical answer every time: {identical} of {len(variation)}")

    # 4. speed and score
    times = [s.total_time for s in samples if s.total_time is not None]
    speed = {}
    if times:
        speed = {
            "samples": len(times),
            "median_seconds": round(statistics.median(times), 2),
            "mean_seconds": round(statistics.mean(times), 2),
            "samples_per_hour_one_at_a_time": round(3600 / statistics.mean(times)),
        }
        print(
            f"\n4. Speed: median {speed['median_seconds']}s per sample,"
            f" about {speed['samples_per_hour_one_at_a_time']} samples/hour"
        )
    score = None
    if log.results and log.results.scores:
        # Inspect first averages the repeats of each question (epochs), then
        # computes the metrics across questions. That is the honest way: 20
        # repeats of one question are not 20 independent pieces of evidence.
        score = {"questions": len(by_id), "metrics": {}}
        print(f"   Scores (over {len(by_id)} distinct questions/scenarios):")
        for res in log.results.scores:
            metrics = {k: round(m.value, 4) for k, m in res.metrics.items()}
            score["metrics"][res.name] = metrics
            print(f"     {res.name:<20} " + ", ".join(f"{k}={v}" for k, v in metrics.items()))
        per_q = defaultdict(list)
        for s in samples:
            if s.scores:
                v = next(iter(s.scores.values())).value
                per_q[str(s.id)].append(v == "C" or (isinstance(v, dict) and v.get("utility") == 1))
        shaky = [q for q, r in per_q.items() if 0 < sum(r) < len(r)]
        wrong = [q for q, r in per_q.items() if sum(r) == 0]
        score["always_wrong"], score["sometimes_wrong"] = wrong, shaky
        print(f"   Always wrong: {wrong or 'none'}   Right only sometimes: {shaky or 'none'}")
    errors = sum(1 for s in samples if s.error)
    print(f"   Samples with errors: {errors}  (every planned run is counted)")

    # summary to commit
    stage = (spec.metadata or {}).get("stage", "other")
    OUT_DIR = RESULTS / f"stage{stage}"
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    summary = {
        "log_file": path.name,
        "log_sha256": sha256_file(path),
        "task": spec.task,
        "task_version": spec.task_version,
        "model": spec.model,
        "git_commit": rev.commit if rev else None,
        "git_dirty": rev.dirty if rev else None,
        "status": log.status,
        "settings_sent": sorted({json.dumps(s, sort_keys=True) for s in sent}),
        "samples_with_thinking": thought,
        "variation": variation,
        "speed": speed,
        "score": score,
        "samples_with_errors": errors,
    }
    out = OUT_DIR / (path.stem + ".summary.json")
    out.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(f"\nLog SHA-256: {summary['log_sha256']}")
    print(f"Wrote {out}")
    print("Commit it before the next run (the pre-run gate requires a clean tree):")
    print(f"  git add {OUT_DIR} && git commit -m \"Results: {path.stem}\"")


if __name__ == "__main__":
    main()
