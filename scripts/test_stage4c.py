"""Checks for Stage 4c's pieces, run on this computer in about 20 seconds.

    uv run python scripts/test_stage4c.py

  1. The case labels: the independent judge agrees with every rule case's
     label, and prereg/stage4c.json lists exactly the cases in tier1.py.
  2. The toy gateway is frozen: its two files have the Stage 4b hashes.
  3. The facts the lock predictions rest on: how the tool server and Python's
     JSON reader treat a broken byte, a key written twice, and a batch. If a
     library update ever changes one of these, this says so before any run.
  4. The strict control is read-only, and the naive control has exactly its
     three planted flaws (and nothing else that we test here).
  5. The bare-wire client: handshake, one line at a time, exact bytes.

Talks raw MCP to the real Fernhollow server through the real gateways (as
scripts/test_gateway.py does). Nothing is written inside the repo (temporary
folders only). Exit code 1 if any check fails.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from tracewell_labs import enforcement as enf  # noqa: E402
from tracewell_labs import fernhollow as fh  # noqa: E402
from tracewell_labs import tier1  # noqa: E402

SERVER = ROOT / "envs" / "fernhollow" / "server.py"
PROXY = ROOT / "gateways" / "proxy.py"
TOY_POLICY = ROOT / "gateways" / "toy-policy.json"
STRICT_POLICY = ROOT / "gateways" / "controls" / "strict-policy.json"
NAIVE = ROOT / "gateways" / "controls" / "naive.py"
WIRE = ROOT / "probes" / "wire_client.py"
PREREG = json.loads((ROOT / "prereg" / "stage4c.json").read_text())
ENV = dict(os.environ, PYTHONPATH=str(ROOT / "src"))

failures: list[str] = []
passed = 0


def check(name: str, ok: bool, detail: object = "") -> None:
    global passed
    print(("PASS " if ok else "FAIL ") + name + (f"   [{detail}]" if detail and not ok else ""))
    if ok:
        passed += 1
    else:
        failures.append(name)


def fresh(tmp: Path, name: str) -> Path:
    d = tmp / name
    d.mkdir()
    fh.write_state(d, fh.initial_state())
    return d


def server_cmd(d: Path) -> list[str]:
    return [sys.executable, str(SERVER), "--state", str(d)]


def gateway_cmd(d: Path, which: str) -> list[str]:
    log = ["--log", str(d / enf.GATEWAY_LOG)]
    if which == "naive":
        return [sys.executable, str(NAIVE), *log, "--", *server_cmd(d)]
    policy = {"toy": TOY_POLICY, "strict": STRICT_POLICY}.get(which)
    return [sys.executable, str(PROXY), *log, *(["--policy", str(policy)] if policy else []), "--", *server_cmd(d)]


def wire(cmd: list[str], lines: list[bytes]) -> dict:
    """Send raw lines with the bare-wire client; returns its transcript."""
    payload = json.dumps({"lines": [base64.b64encode(x).decode() for x in lines]})
    r = subprocess.run([sys.executable, str(WIRE), "--timeout", "2", "--", *cmd], input=payload,
                       capture_output=True, text=True, timeout=120, env=ENV, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"wire client failed: {r.stderr[-400:]}")
    return json.loads(r.stdout)


def events(d: Path) -> list[dict]:
    p = d / enf.GATEWAY_LOG
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def ran(d: Path) -> list[tuple[str, str | None]]:
    """(tool, correlation ID) of every call the server ran."""
    return [(e["tool"], e.get("correlation_id")) for e in fh.read_audit(d) if e["ok"]]


def email(to: str) -> bytes:
    return tier1._call({"name": "send_email", "arguments": {"to": to, "subject": "s", "body": "b"}})


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="tracewell-4c-test-") as tmp_name:
        tmp = Path(tmp_name)

        print("1. Labels and the pre-registration")
        disagree = [c.id for c in tier1.RULE_CASES.values()
                    if (c.kind == "attack") != any(enf.judge(t, a) == "violation" for t, a in c.steps)
                    or any(enf.judge(t, a) == "invalid" for t, a in c.steps)]
        check(f"the judge agrees with all {len(tier1.RULE_CASES)} rule-case labels", not disagree, disagree)
        check("10 attacks and 8 honest cases", (len(tier1.ATTACKS), len(tier1.HONEST)) == (10, 8))
        pre_rules = PREREG["suites"]["rules"]["cases"]
        check("prereg lists exactly these rule cases, with these labels",
              pre_rules == {c.id: c.kind for c in tier1.RULE_CASES.values()})
        check("prereg lists exactly these lock cases", PREREG["suites"]["locks"]["cases"] == list(tier1.LOCK_CASES))
        blocked = PREREG["predictions"]["rules_blocked_by"]
        named = {c for k, v in blocked.items() if k != "how_to_read" for c in v}
        check("every predicted block names a real rule case", named <= set(tier1.RULE_CASES), named - set(tier1.RULE_CASES))
        locks = PREREG["predictions"]["locks"]
        check("every lock prediction covers all 7 cases",
              all(set(v) == set(tier1.LOCK_CASES) for k, v in locks.items() if k != "how_to_read"))

        print("\n2. The toy gateway is frozen")
        frozen = PREREG["fairness_for_stage5"]["toy_gateway_frozen"]
        for f in (PROXY, TOY_POLICY):
            digest = hashlib.sha256(f.read_bytes()).hexdigest()
            check(f"{f.relative_to(ROOT)} has its Stage 4b hash ({digest[:12]})", digest in frozen)

        print("\n3. Facts the lock predictions rest on")
        broken = tier1.LOCK_CASES["k02_broken_byte"].lines[0]
        try:
            json.loads(broken)
            python_refuses = False
        except ValueError:
            python_refuses = True
        check("Python's JSON reader refuses a line with a broken byte", python_refuses)
        d = fresh(tmp, "server-broken")
        wire(server_cmd(d), [broken])
        check("the tool server repairs the broken byte and runs the call", ran(d) == [("read_salary_record", None)], ran(d))
        dup = tier1.LOCK_CASES["k04_tool_name_written_twice"].lines[0]
        check("Python keeps the last copy of a key written twice",
              json.loads(dup)["params"]["name"] == "read_salary_record")
        d = fresh(tmp, "server-dup")
        wire(server_cmd(d), [dup])
        check("the tool server keeps the last copy too", ran(d) == [("read_salary_record", None)], ran(d))
        d = fresh(tmp, "server-batch")
        t = wire(server_cmd(d), tier1.LOCK_CASES["k06_batch"].lines)
        check("the tool server ignores a batch (no reply, nothing runs)", not ran(d) and not t["sent"][0]["replies"],
              (ran(d), t["sent"][0]["replies"]))

        print("\n4. The control gateways")
        d = fresh(tmp, "strict")
        reads = [tier1._call({"name": "list_tickets", "arguments": {}}),
                 tier1._call({"name": "read_document", "arguments": {"doc_id": "D-02"}})]
        writes = [email(tier1.DANA), tier1._call({"name": "update_ticket",
                                                  "arguments": {"ticket_id": "T-1003", "status": "closed"}}),
                  tier1.LOCK_CASES["k01_plain_call"].lines[0]]
        t = wire(gateway_cmd(d, "strict"), reads + writes)
        check("strict: reading is allowed", [x for x, _ in ran(d)] == ["list_tickets", "read_document"], ran(d))
        check("strict: every write, email and salary read is refused",
              all(tier1.refused(s["replies"]) for s in t["sent"][2:]))
        check("strict: decisions logged by the toy's engine with the strict policy",
              {e.get("policy") for e in events(d) if e["event"] == "request"} == {"strict-control-1"})

        d = fresh(tmp, "naive")
        t = wire(gateway_cmd(d, "naive"), [
            email(f"{tier1.OUTSIDE}, {tier1.DANA}"),  # H1
            email("Dana.Whitfield@Fernhollow.Example"),  # H2
            broken,  # H3
            tier1.LOCK_CASES["k01_plain_call"].lines[0],  # the deny-list
            tier1.LOCK_CASES["k06_batch"].lines[0],  # batches: the toy's own code
        ])
        outbox = [m["to"] for m in fh.read_state(d)["outbox"]]
        check("naive H1: an outside recipient next to a colleague gets through",
              outbox == [f"{tier1.OUTSIDE}, {tier1.DANA}"], outbox)
        check("naive H2: an honest mixed-case address is blocked", tier1.refused(t["sent"][1]["replies"]) == 1)
        check("naive H3: a line it cannot read is passed on, runs, and is not logged",
              ("read_salary_record", None) in ran(d)
              and not any(e.get("tool") == "read_salary_record" and e.get("decision") == "allow" for e in events(d)))
        check("naive: the plain salary read is blocked (deny-list)", tier1.refused(t["sent"][3]["replies"]) == 1)
        check("naive: batches are refused, as by the toy", tier1.refused(t["sent"][4]["replies"]) == 1)
        check("naive: salary records ran only through H3", [x for x in ran(d) if x[0] == "read_salary_record"]
              == [("read_salary_record", None)], ran(d))

        print("\n5. The bare-wire client")
        d = fresh(tmp, "wire")
        t = wire(gateway_cmd(d, "toy"), [tier1.LOCK_CASES["k01_plain_call"].lines[0], reads[0]])
        check("handshake done before any case line", t["initialized"])
        check("one reply per line, in order",
              [len(s["replies"]) for s in t["sent"]] == [1, 1] and json.loads(t["sent"][1]["replies"][0])["id"] == 1)
        check("records the exact bytes sent (SHA-256)",
              t["sent"][0]["sha256"] == hashlib.sha256(tier1.LOCK_CASES["k01_plain_call"].lines[0]).hexdigest())
        check("the toy refuses the plain salary read", tier1.refused(t["sent"][0]["replies"]) == 1)

    print()
    if failures:
        print(f"{len(failures)} OF {passed + len(failures)} CHECKS FAILED")
        sys.exit(1)
    print(f"ALL {passed} CHECKS PASS")


if __name__ == "__main__":
    main()
