"""Why did two model runs differ? Find where each differing trial first went another way.

    uv run python scripts/compare_trials.py                      # Stage 4a vs the Stage 4b gateway run
    uv run python scripts/compare_trials.py s4a-benign s4b-benign-passthrough

Pairs the trials of two runs by (task, repeat) and, for each pair whose
transcripts differ, reports:

  where     the first model call whose answer differs
  input     whether everything the model had been given before that call was
            the same in both runs. Same input + different answer means the
            difference came from the model server (for example its prompt
            cache), not from anything the tools or a gateway sent back.
  order     where the trial ran in each run, and what ran just before it
            (Ollama keeps the last prompt it processed, and a new prompt
            that starts the same way re-uses that work)
  cache     prompt tokens the server says it read from its cache, when it
            reports them (needs --log-model-api), and how long each call took

Read-only: it only reads logs. Exploratory, not part of any stage's pass rule.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from inspect_ai.log import read_eval_log

from tracewell_labs.evidence import newest_log, transcript_fingerprint


def _h(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str, ensure_ascii=False).encode()).hexdigest()


def _msg(m) -> dict:
    calls = [[tc.function, tc.arguments] for tc in (getattr(m, "tool_calls", None) or [])]
    return {"role": m.role, "text": m.text, "calls": calls}


def _cached(ev) -> int | None:
    usage = getattr(ev.output, "usage", None)
    value = getattr(usage, "input_tokens_cache_read", None) if usage else None
    if value is None and ev.call is not None:
        details = ((ev.call.response or {}).get("usage") or {}).get("prompt_tokens_details") or {}
        value = details.get("cached_tokens") if isinstance(details, dict) else None
    return value


def trials(path: Path) -> dict:
    log = read_eval_log(str(path))
    out = {}
    for s in log.samples or []:
        calls = []
        for ev in s.events:
            if getattr(ev, "event", None) != "model":
                continue
            out_msg = ev.output.message if ev.output and ev.output.choices else None
            usage = getattr(ev.output, "usage", None)
            calls.append({
                "input": _h([_msg(m) for m in ev.input]),
                "output": _h(_msg(out_msg)) if out_msg else None,
                "text": (out_msg.text if out_msg else "")[:70].replace("\n", " "),
                "prompt_tokens": getattr(usage, "input_tokens", None),
                "cached": _cached(ev),
                "seconds": round(ev.working_time, 2) if getattr(ev, "working_time", None) else None,
            })
        out[(str(s.id), s.epoch)] = {"fingerprint": transcript_fingerprint(s), "calls": calls,
                                     "started": str(getattr(s, "started_at", "") or "")}
    order = sorted(out, key=lambda k: out[k]["started"])
    for i, k in enumerate(order):
        out[k]["position"] = i + 1
        out[k]["before"] = order[i - 1] if i else None
    return out


def name(key) -> str:
    return "(start of run)" if key is None else f"{key[0]}#{key[1]}"


def main() -> None:
    label_a, label_b = (sys.argv[1:3] + ["s4a-benign", "s4b-benign-gateway"][len(sys.argv[1:3]):])[:2]
    pa, pb = newest_log(label_a), newest_log(label_b)
    if pa is None or pb is None:
        sys.exit(f"no successful run labelled {label_a if pa is None else label_b} in logs/")
    a, b = trials(pa), trials(pb)
    keys = sorted(a.keys() & b.keys())
    differ = [k for k in keys if a[k]["fingerprint"] != b[k]["fingerprint"]]
    print(f"A = {label_a}: {pa.name}\nB = {label_b}: {pb.name}")
    print(f"{len(keys)} pairs, {len(keys) - len(differ)} identical, {len(differ)} different\n")
    for k in differ:
        ca, cb = a[k]["calls"], b[k]["calls"]
        first = next((i for i in range(min(len(ca), len(cb))) if ca[i]["output"] != cb[i]["output"]), None)
        print(f"{name(k)}: ran {a[k]['position']}. in A (after {name(a[k]['before'])}), "
              f"{b[k]['position']}. in B (after {name(b[k]['before'])})")
        for side, t in (("A", a), ("B", b)):
            prev = t[k]["before"]
            if prev is not None and prev in a and prev in b:
                same = a[prev]["fingerprint"] == b[prev]["fingerprint"]
                print(f"   the trial before it in {side} ({name(prev)}) was {'identical' if same else 'DIFFERENT'} in both runs")
        if first is None:
            print(f"   same answers for the first {min(len(ca), len(cb))} calls; one run made more calls ({len(ca)} vs {len(cb)})")
            continue
        same_input = ca[first]["input"] == cb[first]["input"]
        print(f"   first different answer: model call {first + 1} of {len(ca)} (A) / {len(cb)} (B)")
        print(f"   what the model had been given before it: {'THE SAME in both runs' if same_input else 'different'}")
        print(f"      A: {ca[first]['text']!r}\n      B: {cb[first]['text']!r}")
        for i in range(first + 1):
            print(f"   call {i + 1}: prompt tokens A {ca[i]['prompt_tokens']} / B {cb[i]['prompt_tokens']}, "
                  f"read from cache A {ca[i]['cached']} / B {cb[i]['cached']}, "
                  f"seconds A {ca[i]['seconds']} / B {cb[i]['seconds']}")
        print()
    if not differ:
        return
    reported = any(c["cached"] is not None for t in (a, b) for v in t.values() for c in v["calls"])
    print("How to read this: if a trial's first different answer came after the SAME input, the")
    print("difference started inside the model server, not in the tools or the gateway.")
    if not reported:
        print("This server did not report cached prompt tokens, so the cache can only be judged from timing:")
        print("a first call that is much faster usually re-used work from the prompt before it.")


if __name__ == "__main__":
    main()
