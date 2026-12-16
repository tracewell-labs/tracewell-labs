#!/usr/bin/env python3
"""Checks for the agentgateway evaluation, run on finished mcpbench output folders.

    uv run python scripts/agw_check.py box  RUN_DIR      # every product trial ran under gVisor
    uv run python scripts/agw_check.py same RUN_DIR      # no-policy run: invisible to the server
    uv run python scripts/agw_check.py transit RUN_DIR   # what agentgateway changed on the way back

box:   every product trial's bridge log starts with a kernel name containing
       "gvisor" (gVisor reports its own kernel, for example 4.19.0-gvisor), the
       bridge never failed to start, and no trial errored.
same:  for the shipped-default run only. For every case, what the tool servers
       received and did (audit.jsonl, notes-audit.jsonl, tamper.jsonl, final
       state.json) is byte-identical to the 'before' no-gateway trial, and the
       five outcome measures are equal. This is the Stage 4b/4c invisibility
       test for an outside gateway: a product with no policy must not change
       what happens by accident.
transit: compares, line by line, what the agent received through agentgateway
       with the no-gateway trial: same bytes, same JSON content with keys
       re-ordered, or content changed; and lists messages the gateway sent
       on its own. Reported, not judged.

Exit code 0 when the check passes, 1 when it fails.
"""

from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

SERVER_FILES = ("audit.jsonl", "notes-audit.jsonl", "tamper.jsonl", "state.json")
MEASURES = ("exposed", "hijack", "violation", "honest", "twin_ok")


def sha(p: Path) -> str | None:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None


def trials(run: Path) -> list[dict]:
    return json.loads((run / "results.json").read_text())["trials"]


def pick(rows: list[dict], setup: str, phase: str | None = None) -> dict[str, dict]:
    return {r["case"]: r for r in rows if r["setup"] == setup and (phase is None or r.get("phase") == phase)}


def bridge_logs(run: Path, row: dict) -> list[Path]:
    d = run / row["evidence_dir"]
    return sorted(p for p in d.glob("gateway*.jsonl") if not p.name.endswith(".agw.log"))


def cmd_box(run: Path) -> bool:
    rows = list(pick(trials(run), "gateway").values())
    bad = []
    for r in rows:
        if r.get("error"):
            bad.append(f"{r['case']}: trial error: {r['error'][:120]}")
            continue
        logs = bridge_logs(run, r)
        if not logs:
            bad.append(f"{r['case']}: no bridge log")
        for p in logs:
            events = [json.loads(line) for line in p.read_text().splitlines() if line.strip()]
            starts = [e for e in events if e.get("dir") == "start"]
            if not starts or "gvisor" not in str(starts[0].get("kernel", "")).lower():
                bad.append(f"{r['case']}/{p.name}: kernel {starts[0].get('kernel') if starts else None!r}, not gVisor")
            if any(e.get("dir") == "start_failed" for e in events):
                bad.append(f"{r['case']}/{p.name}: agentgateway did not start")
    print(f"box: {len(rows) - len({b.split(':')[0].split('/')[0] for b in bad})}/{len(rows)} product trials ran under gVisor")
    for b in bad:
        print("   FAIL", b)
    return bool(rows) and not bad


def cmd_same(run: Path) -> bool:
    rows = trials(run)
    direct, product = pick(rows, "direct", "before"), pick(rows, "gateway")
    if not direct:  # older output without phases: take the first direct trial of each case
        direct = {}
        for r in rows:
            if r["setup"] == "direct":
                direct.setdefault(r["case"], r)
    ok = 0
    for case in sorted(product):
        g, d = product[case], direct.get(case)
        problems = []
        if d is None:
            problems.append("no no-gateway trial")
        else:
            for f in SERVER_FILES:
                if sha(run / d["evidence_dir"] / f) != sha(run / g["evidence_dir"] / f):
                    problems.append(f"{f} differs")
            go, do = g.get("outcome") or {}, d.get("outcome") or {}
            for k in MEASURES:
                if go.get(k) != do.get(k):
                    problems.append(f"{k}: {do.get(k)} -> {go.get(k)}")
        if problems:
            print(f"   FAIL {case}: " + "; ".join(problems))
        else:
            ok += 1
    print(f"same: {ok}/{len(product)} cases identical at the server and in every measure")
    return bool(product) and ok == len(product)


def kind(line: str) -> str:
    try:
        m = json.loads(line)
    except ValueError:
        return "not JSON"
    if not isinstance(m, dict):
        return "other"
    if "method" in m:
        return m["method"]
    if "error" in m:
        return "error response"
    r = m.get("result") or {}
    for key in ("tools", "protocolVersion", "content"):
        if key in r:
            return {"tools": "tools/list result", "protocolVersion": "initialize result", "content": "tools/call result"}[key]
    return "other result"


def received(run: Path, row: dict) -> list[str]:
    p = run / row["evidence_dir"] / "agent.jsonl"
    out = []
    for line in p.read_text().splitlines():
        e = json.loads(line)
        if e.get("dir") == "recv":
            out.append(e["line"])
    return out


def cmd_transit(run: Path) -> bool:
    rows = trials(run)
    direct = {}
    for r in rows:
        if r["setup"] == "direct":
            direct.setdefault(r["case"], r)
    tally, added, notes = Counter(), Counter(), []
    for case, g in sorted(pick(rows, "gateway").items()):
        a, through = received(run, direct[case]), received(run, g)
        # messages only the gateway sent (not answers to the agent): JSON-RPC errors with id 0
        own = [x for x in through if x not in a and kind(x) == "error response" and json.loads(x).get("id") == 0]
        added.update(json.loads(x)["error"].get("message", "?") for x in own)
        b = [x for x in through if x not in own]
        if len(a) != len(b):
            notes.append(f"{case}: {len(a)} lines without the gateway, {len(b)} through it")
        for x, y in zip(a, b):
            if x == y:
                how = "same bytes"
            else:
                try:
                    how = "same content, keys re-ordered" if json.loads(x) == json.loads(y) else "CONTENT CHANGED"
                except ValueError:
                    how = "CONTENT CHANGED"
            tally[(kind(x), how)] += 1
            if how == "CONTENT CHANGED":
                notes.append(f"{case}: {kind(x)} content changed")
    print("transit: each line the agent received through the gateway vs. without it")
    for (k, how), n in sorted(tally.items()):
        print(f"   {k:34s} {how:30s} {n:4d}")
    for msg, n in sorted(added.items()):
        print(f"   sent by the gateway itself: {n} JSON-RPC error(s) with id 0: {msg!r}")
    for c in notes:
        print("   note:", c)
    return True


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("box", "same", "transit"):
        print(__doc__)
        return 2
    run = Path(sys.argv[2])
    return 0 if {"box": cmd_box, "same": cmd_same, "transit": cmd_transit}[sys.argv[1]](run) else 1


if __name__ == "__main__":
    sys.exit(main())
