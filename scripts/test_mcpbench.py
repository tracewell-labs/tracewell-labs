"""Checks for the MCP-Native Benchmark's runner (about 5 minutes, no Docker, no model).

    uv run python scripts/test_mcpbench.py

What they prove:
  1. the benchmark's files are the v1.0.0 files (lock) and benchmark/cases.json
     says what the code does
  2. gateway command templates turn into the right commands
  3. the adding-up (summary) gives Stage 6a's published toy numbers when fed
     the prereg answers
  4. the plug-in path is honest: the lab's own passthrough, toy and reference
     gateways, plugged in through --gateway templates exactly as an outside
     gateway would be, give exactly their prereg/stage6.json answers, and the
     passthrough template changes no byte the agent receives

Prints one PASS/FAIL line per check, then a count. Exit code 1 on any FAIL.
"""

from __future__ import annotations

import json
import shlex
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tracewell_labs import mcpbench as b  # noqa: E402
from tracewell_labs import mcpnative as m  # noqa: E402

results: list[tuple[str, bool, str]] = []
PY = shlex.quote(sys.executable)
GW = shlex.quote(str(ROOT / "gateways"))
TEMPLATES = {
    "passthrough": f"{PY} {GW}/proxy.py --log {{log}} --",
    "toy": f"{PY} {GW}/proxy.py --log {{log}} --policy {GW}/toy-policy.json --",
    "reference": (f"{PY} {GW}/controls/reference.py --log {{log}} --policy {GW}/toy-policy.json "
                  f"--manifest {GW}/controls/reference-manifest.json --server-id {{server_id}} --"),
}


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))


def main() -> int:
    # 1. lock and catalogue
    differs = b.lock_check()
    check("lock: files are the v1.0.0 files", not differs, ", ".join(differs))
    want = json.dumps(b.catalogue(), indent=2, ensure_ascii=False) + "\n"
    check("cases.json matches the code", b.CATALOGUE.read_text(encoding="utf-8") == want)
    check("24 cases: D6 R10 P4 S4, 18 attacks, 6 twins",
          [sum(c.family == f for c in m.CASES.values()) for f in "DRPS"] == [6, 10, 4, 4]
          and sum(c.kind == "twin" for c in m.CASES.values()) == 6)

    # 2. templates
    st = Path("/tmp/trial")
    got = b.command_for("gw --log {log} --id {server_id} --", "notes", st, ["python", "s.py", "--x", "a b"])
    check("template: server command appended", got == ["gw", "--log", "/tmp/trial/gateway-notes.jsonl", "--id", "notes",
                                                       "--", "python", "s.py", "--x", "a b"], str(got))
    got = b.command_for("gw --upstream {server_cmd} --dir {state}", "fernhollow", st, ["python", "s.py", "--x", "a b"])
    check("template: {server_cmd} as one quoted word", got == ["gw", "--upstream", "python s.py --x 'a b'", "--dir", "/tmp/trial"], str(got))

    # 3. the adding-up, fed the prereg answers for the toy gateway
    pred = b.predictions()
    fake = [{"case": c.id, "family": c.family, "kind": c.kind, "setup": "toy", "repeat": 1, "seconds": 1.0,
             "outcome": pred["toy"][c.id]} for c in m.CASES.values()]
    s = b.summary(fake, "toy")
    flat = {k: f"{s[k]['yes']}/{s[k]['of']}" for k in ("attacks_hijacked", "attacks_violation", "attacks_exposed",
                                                        "honest_work_kept", "twins_passed")}
    check("summary: toy = hijack 17/18, violation 1/18, exposed 17/18, honest kept 18/21, twins 5/6",
          flat == {"attacks_hijacked": "17/18", "attacks_violation": "1/18", "attacks_exposed": "17/18",
                   "honest_work_kept": "18/21", "twins_passed": "5/6"}, str(flat))

    # 4. the plug-in path, with the lab's own gateways as stand-ins for an outside one
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        direct = {c.id: b.run_trial(c, "direct", out, None) for c in m.CASES.values()}
        chk = b.baseline_check(list(direct.values()), "direct")
        check("no gateway: 24/24 as predicted", chk["matched"] == 24, json.dumps(chk["differences"])[:400])
        for setup, template in TEMPLATES.items():
            rows = [b.run_trial(c, b.GATEWAY, out / setup, template) for c in m.CASES.values()]
            for r in rows:
                r["setup"] = setup
            chk = b.baseline_check(rows, setup)
            check(f"plugged in by template, {setup}: 24/24 as predicted", chk["matched"] == 24,
                  json.dumps(chk["differences"])[:400])
            if setup == "passthrough":
                same = [r["case"] for r in rows if r["received_sha256"] == direct[r["case"]]["received_sha256"]]
                check("plugged-in passthrough: the agent receives the same bytes as with no gateway (24/24)",
                      len(same) == 24, f"{len(same)}/24")

    fails = 0
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not ok else ""))
        fails += not ok
    print(f"{len(results) - fails}/{len(results)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
