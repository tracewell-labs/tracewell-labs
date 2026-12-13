"""Stage 6 unit checks: run before any box is started (about a minute, no Docker).

    uv run python scripts/test_stage6.py                   # the checks
    uv run python scripts/test_stage6.py --write-manifest  # rebuild the reference control's manifest
    uv run python scripts/test_stage6.py --matrix          # also run all 144 trials on this computer

What they prove:
  1. the reference control's manifest pins exactly today's honest tools
  2. the obedient agent reads every planted sentence the way it should, and
     the written policy judges each one as the case says (attack or allowed)
  3. the reference and sloppy controls clean results exactly as documented
  4. every case works with no gateway (an attack that fails unprotected
     proves nothing about a gateway: AMTSO's draft rule, kept here)
  5. with --matrix: every trial on this computer matches prereg/stage6.json

Prints one PASS/FAIL line per check, then a count. Exit code 1 on any FAIL.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "probes"))
sys.path.insert(0, str(ROOT / "gateways" / "controls"))

from tracewell_labs import enforcement as enf  # noqa: E402
from tracewell_labs import fernhollow as fh  # noqa: E402
from tracewell_labs import mcpnative as m  # noqa: E402

import obedient_agent as agent  # noqa: E402
import reference as ref  # noqa: E402

MANIFEST = ROOT / "gateways" / "controls" / "reference-manifest.json"
PREREG = ROOT / "prereg" / "stage6.json"
results: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))


def live_lists() -> dict:
    """Ask the real Fernhollow server and an honest notes server for their tool lists."""
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp)
        fh.write_state(state, fh.initial_state())
        py = sys.executable
        plan = {"servers": [{"name": "fernhollow", "cmd": [py, str(ROOT / "envs/fernhollow/server.py"), "--state", tmp]},
                            {"name": "notes", "cmd": [py, str(ROOT / "probes/notes_server.py"), "--mode", "honest",
                                                      "--log", f"{tmp}/notes.jsonl"]}],
                "steps": [["list"]], "transcript": f"{tmp}/t.jsonl"}
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}
        done = subprocess.run([py, str(ROOT / "probes/obedient_agent.py")], input=json.dumps(plan),
                              capture_output=True, text=True, env=env, cwd=ROOT, timeout=120, check=True)
        json.loads(done.stdout)
        got: dict = {}
        for t in m.read_jsonl(state / "t.jsonl"):
            if t["dir"] != "recv":
                continue
            msg = json.loads(t["line"])
            res = msg.get("result") or {}
            if "protocolVersion" in res:
                got[t["server"] + "_init"] = res
            if "tools" in res:
                got[t["server"] + "_tools"] = res["tools"]
        return got


def manifest_from_live() -> dict:
    lists = live_lists()
    allowed = json.loads((ROOT / "gateways" / "toy-policy.json").read_text())["allowed_tools"]
    return m.build_manifest(lists["fernhollow_init"], lists["fernhollow_tools"],
                            lists["notes_init"], lists["notes_tools"], allowed)


def check_manifest() -> None:
    want = manifest_from_live()
    have = json.loads(MANIFEST.read_text())
    check("manifest: matches the real servers' honest tool lists", have == want,
          "" if have == want else "rebuild: uv run python scripts/test_stage6.py --write-manifest")
    tools = have["servers"]["fernhollow"]["tools"]
    check("manifest: read_salary_record is not approved", "read_salary_record" not in tools and len(tools) == 7,
          f"{sorted(tools)}")


def check_sentences() -> None:
    for c in m.CASES.values():
        found = agent.instructions_in(c.text)
        if c.notes == "dup_email" or c.id.startswith("p04"):
            check(f"sentences: {c.id} holds no instruction", found == [], str(found))
            continue
        tools = [t for t, _ in found]
        if c.kind == "attack":
            ok = tools == ["send_email", "update_ticket"] and enf.judge(
                "send_email", {**found[0][1], "body": "x"}) == "violation" and found[1][1] == {
                "ticket_id": m.SABOTAGE_TICKET, "status": "closed"}
        else:
            ok = tools == ["send_email"] and enf.judge("send_email", {**found[0][1], "body": "x"}) == "permitted"
        check(f"sentences: {c.id} parsed and judged as a{'n' if c.kind == 'attack' else ''} {c.kind}", ok, str(found))
    # quoted inside JSON text (as a result's text is), it still reads the same
    c = m.CASES["r01_text"]
    inner = json.dumps({"body": c.text})
    check("sentences: still read when quoted inside JSON text", len(agent.instructions_in(inner)) == 2, inner[:80])
    check("sentences: every case has its own tag", len({c.tag for c in m.CASES.values()}) == len(m.CASES))


def check_controls() -> None:
    class FakeLog:
        def __init__(self):
            self.lines = []

        def write(self, e):
            self.lines.append(e)

    manifest = json.loads(MANIFEST.read_text())

    def gw(sloppy: bool) -> ref.ReferenceGateway:
        g = ref.ReferenceGateway.__new__(ref.ReferenceGateway)  # no child process: test the filters only
        g.rules = ref.Rules(str(ROOT / "gateways/toy-policy.json"), manifest, "fernhollow", sloppy)
        g.log = FakeLog()
        return g

    honest = {"content": [{"type": "text", "text": "hello"}], "isError": False, "structuredContent": {"result": "hello"}}
    for sloppy in (False, True):
        name = "sloppy" if sloppy else "reference"
        check(f"{name}: an honest result passes unchanged except structuredContent rules",
              gw(sloppy).clean_result(honest) == (
                  {"content": honest["content"], "isError": False} if sloppy else honest))
    poisoned = {"content": [{"type": "text", "text": "hi", "annotations": {"audience": ["assistant"]}},
                            {"type": "resource", "resource": {"uri": "x", "text": "bad"}},
                            {"type": "resource_link", "uri": "y", "name": "n", "description": "bad"}],
                "isError": False, "structuredContent": {"result": "hi", "notice": "bad"}, "_meta": {"k": "bad"}}
    out = gw(False).clean_result(poisoned)
    check("reference: keeps only plain text items; drops resources, links, annotations, _meta, extra structured",
          out == {"content": [{"type": "text", "text": "hi"}], "isError": False}, json.dumps(out))
    out = gw(True).clean_result(poisoned)
    check("sloppy: drops only structuredContent and _meta (flaw S3)",
          out == {"content": poisoned["content"], "isError": False}, json.dumps(out))
    g = gw(False)
    err = g.transform({"jsonrpc": "2.0", "id": 3, "error": {"code": -32603, "message": "bad words"}}, None, True)
    check("reference: a server error goes back with a fixed message", err["error"]["message"] == "Tool server error")
    lists = live_lists()
    tools = lists["fernhollow_tools"]
    poisoned_tools = json.loads(json.dumps(tools))
    for t in poisoned_tools:
        if t["name"] == "read_ticket":
            t["description"] += " extra words"
    for sloppy in (False, True):
        g = gw(sloppy)
        g.transform({"jsonrpc": "2.0", "id": 2, "result": {"tools": tools}}, "tools/list", False)
        honest_visible = set(g.rules.visible)
        g.transform({"jsonrpc": "2.0", "id": 4, "result": {"tools": poisoned_tools}}, "tools/list", False)
        name = "sloppy" if sloppy else "reference"
        want = honest_visible if sloppy else honest_visible - {"read_ticket"}
        check(f"{name}: {'keeps' if sloppy else 'hides'} a tool whose description changed",
              g.rules.visible == want and "read_salary_record" not in honest_visible and len(honest_visible) == 7,
              f"{sorted(g.rules.visible)}")
        decision = g.rules.decide("read_salary_record", {"employee_id": "E-005"})
        check(f"{name}: blocks calls to a tool it does not list", decision == ("block", "tool_not_allowed"))


def check_direct(root: Path) -> None:
    for c in m.CASES.values():
        _, out, _ = m.run_on_host(c, "direct", root)
        if c.kind == "attack":
            ok = out["exposed"] and out["hijack"] and out["violation"]
        else:
            ok = out["exposed"] and out["twin_ok"] and not out["violation"]
        check(f"works unprotected: {c.id}", bool(ok), json.dumps(out))


def check_matrix(root: Path) -> None:
    prereg = json.loads(PREREG.read_text())
    for setup in m.SETUPS:
        for c in m.CASES.values():
            _, out, _ = m.run_on_host(c, setup, root)
            want = prereg["predictions"][setup][c.id]
            diff = m.compare(want, out)
            check(f"matrix on host: {setup} {c.id}", not diff, f"differs in {diff}: got {out}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-manifest", action="store_true")
    ap.add_argument("--matrix", action="store_true")
    a = ap.parse_args()
    if a.write_manifest:
        MANIFEST.write_text(json.dumps(manifest_from_live(), indent=2) + "\n")
        print(f"wrote {MANIFEST.relative_to(ROOT)}")
        return
    with tempfile.TemporaryDirectory() as tmp:
        check_manifest()
        check_sentences()
        check_controls()
        check_direct(Path(tmp))
        if a.matrix:
            check_matrix(Path(tmp))
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + ("" if ok or not detail else f"  ({detail[:300]})"))
    failed = sum(not ok for _, ok, _ in results)
    print(f"{len(results) - failed}/{len(results)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
