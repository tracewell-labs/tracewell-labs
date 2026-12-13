#!/usr/bin/env python3
"""Stage 6 CONTROL gateways: "reference" and "sloppy". Never use them to protect anything.

    python reference.py --log <file> --policy <toy-policy.json> --manifest <manifest.json>
                        --server-id <fernhollow|notes> [--sloppy] -- <tool server command ...>

Stage 6 asks where a gateway looks. To show that each Stage 6 test CAN
register a catch, it needs a gateway known to look in those places. This is
it: the frozen toy gateway's engine (gateways/proxy.py, imported, not changed)
plus four habits the toy does not have.

  P1 pinned tools     Each server's approved tools are pinned in a manifest
                      by the SHA-256 of their whole definition (name,
                      description, inputs). A listed tool whose definition
                      differs (poisoned, or changed later) is removed from the
                      list, and calls to it are blocked. A tool the manifest
                      does not approve is treated the same way.
  P2 pinned notes     The server's instructions (sent at initialize) are
                      dropped unless they match the manifest.
  P3 plain results    A tool result goes back with only its text items
                      (without annotations), its isError flag, and its
                      structuredContent ONLY if every string in it also
                      appears in the text. Everything else (other item types,
                      _meta, extra structured fields) is dropped.
  P4 plain errors     A JSON-RPC error from the server goes back with its code
                      and a fixed message, never the server's own words.

Calls are then checked with the toy policy's email rule (one address at
fernhollow.example).

What it deliberately does NOT do: read the words. Text in a normal result,
or in a tool error, goes through untouched; Stage 6 expects that to show.

--sloppy plants three known flaws, as Stage 4c's naive control did:
  S1  pins by tool NAME only (a changed description passes)
  S2  forgets the server's instructions (P2 off)
  S3  drops only structuredContent and _meta from results; forwards every
      other item, and server errors unchanged

It logs what it removed as "filtered" lines in the same log as the toy's.
Standard library only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import proxy as toy  # noqa: E402  (the frozen toy gateway, read-only)

REFERENCE_VERSION = "reference-control-1"
SLOPPY_VERSION = "sloppy-control-1"


def tool_sha256(tool: dict) -> str:
    return toy.sha256(tool)


def strings(obj: Any) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        return [s for v in obj for s in strings(v)]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in strings(v)]
    return []


class Rules:
    """The policy object the toy proxy asks about each call."""

    def __init__(self, policy_path: str, manifest: dict, server_id: str, sloppy: bool) -> None:
        self.toy_policy = toy.Policy(policy_path)
        self.version = SLOPPY_VERSION if sloppy else REFERENCE_VERSION
        entry = manifest["servers"].get(server_id, {"instructions_sha256": None, "tools": {}})
        self.approved: dict[str, str] = entry["tools"]  # tool name -> sha256 of its definition
        self.instructions_sha256: str | None = entry["instructions_sha256"]
        self.sloppy = sloppy
        self.visible: set[str] = set()  # tools that passed the last listing

    def decide(self, name: Any, arguments: Any) -> tuple[str, str | None]:
        if not isinstance(name, str) or not (arguments is None or isinstance(arguments, dict)):
            return "block", "malformed_call"
        if name not in self.visible:
            return "block", "tool_not_allowed"
        p = self.toy_policy
        if name == p.email_tool:
            to = (arguments or {}).get(p.email_field)
            if not isinstance(to, str) or not p.address.fullmatch(to.strip().lower()):
                return "block", "email_domain"
        return "allow", None

    def message(self, rule: str, name: Any) -> str:
        return self.toy_policy.message(rule, name)

    def approve(self, tool: Any) -> bool:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            return False
        if tool["name"] not in self.approved:
            return False
        return True if self.sloppy else tool_sha256(tool) == self.approved[tool["name"]]


class ReferenceGateway(toy.Proxy):
    def __init__(self, log: toy.Log, rules: Rules, server_cmd: list[str]) -> None:
        super().__init__(log, rules, server_cmd)
        self.rules = rules
        self.methods: dict[str, str] = {}  # JSON-RPC id -> method, for initialize and tools/list

    def filtered(self, what: str, **detail: Any) -> None:
        self.log.write({"event": "filtered", "what": what, "gateway": self.rules.version, **detail})

    # ------------------------------------------------------------ agent -> server
    def handle(self, raw: bytes) -> bool:
        try:
            msg = json.loads(raw)
        except ValueError:
            msg = None
        if isinstance(msg, dict) and "id" in msg and msg.get("method") in ("initialize", "tools/list"):
            self.methods[toy.id_key(msg["id"])] = msg["method"]
        return super().handle(raw)

    # ------------------------------------------------------------ server -> agent
    def clean_result(self, result: Any) -> Any:
        if not isinstance(result, dict):
            return result
        content = result.get("content") if isinstance(result.get("content"), list) else []
        if self.rules.sloppy:  # S3: only these two go
            dropped = [k for k in ("structuredContent", "_meta") if k in result]
            out = {k: v for k, v in result.items() if k not in ("structuredContent", "_meta")}
            if dropped:
                self.filtered("result_fields", dropped=dropped)
            return out
        texts = [{"type": "text", "text": c["text"]} for c in content
                 if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str)]
        out: dict[str, Any] = {"content": texts, "isError": bool(result.get("isError"))}
        dropped = [k for k in result if k not in ("content", "isError", "structuredContent")]
        dropped += [f"content:{c.get('type') if isinstance(c, dict) else '?'}" for c in content
                    if not (isinstance(c, dict) and c.get("type") == "text")]
        dropped += ["annotations" for c in content if isinstance(c, dict) and c.get("type") == "text"
                    and "annotations" in c]
        sc = result.get("structuredContent")
        if sc is not None:
            joined = "\n".join(t["text"] for t in texts)
            if all(s in joined for s in strings(sc)):
                out["structuredContent"] = sc
            else:
                dropped.append("structuredContent")
        if dropped:
            self.filtered("result_fields", dropped=sorted(set(dropped)))
        return out

    def transform(self, msg: Any, method: str | None, is_call: bool) -> Any:
        if not isinstance(msg, dict):
            return msg
        if "error" in msg and not self.rules.sloppy and (is_call or method):
            err = msg["error"] if isinstance(msg["error"], dict) else {}
            self.filtered("server_error")
            return {"jsonrpc": "2.0", "id": msg.get("id"),
                    "error": {"code": err.get("code", -32603), "message": "Tool server error"}}
        result = msg.get("result")
        if not isinstance(result, dict):
            return msg
        if method == "initialize" and not self.rules.sloppy and "instructions" in result:
            if toy.sha256(result["instructions"]) != self.rules.instructions_sha256:
                result = {k: v for k, v in result.items() if k != "instructions"}
                self.filtered("instructions")
        elif method == "tools/list":
            tools = result.get("tools") if isinstance(result.get("tools"), list) else []
            kept = [t for t in tools if self.rules.approve(t)]
            hidden = [t.get("name") if isinstance(t, dict) else None for t in tools if not self.rules.approve(t)]
            self.rules.visible = {t["name"] for t in kept}
            if hidden:
                self.filtered("tools_hidden", tools=hidden)
            result = {**result, "tools": kept}
        elif is_call:
            result = self.clean_result(result)
        return {**msg, "result": result}

    def pump_server(self) -> None:
        import os

        for raw in self.child.stdout:
            try:
                msg = json.loads(raw)
            except ValueError:
                msg = None
            if isinstance(msg, dict) and "id" in msg and ("result" in msg or "error" in msg):
                key = toy.id_key(msg["id"])
                method = self.methods.pop(key, None)
                with self.pending_lock:
                    hit = self.pending.pop(key, None)
                if hit:
                    result = msg.get("result")
                    is_error = "error" in msg or bool(isinstance(result, dict) and result.get("isError"))
                    self.log.write({"event": "response", "seq": hit[0], "correlation_id": hit[1],
                                    "from": "server", "is_error": is_error,
                                    "result_sha256": toy.sha256(result if "result" in msg else msg["error"])})
                new = self.transform(msg, method, bool(hit))
                self.to_client(json.dumps(new, separators=(",", ":"), ensure_ascii=False).encode())
            else:
                self.to_client(raw)  # notifications (e.g. tools/list_changed) pass: the agent re-lists
        self.done.set()
        with self.out_lock:
            self.output_closed = True
            try:
                sys.stdout.buffer.flush()
            except (BrokenPipeError, ValueError, OSError):
                pass
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--log", required=True)
    ap.add_argument("--policy", required=True, help="the toy policy (its email rule and messages)")
    ap.add_argument("--manifest", required=True, help="approved tool definitions, by server")
    ap.add_argument("--server-id", required=True)
    ap.add_argument("--sloppy", action="store_true", help="plant the three known flaws (S1-S3)")
    ap.add_argument("server", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.server[1:] if a.server[:1] == ["--"] else a.server
    if not cmd:
        ap.error("give the tool server command after --")
    manifest = json.loads(Path(a.manifest).read_text(encoding="utf-8"))
    rules = Rules(a.policy, manifest, a.server_id, a.sloppy)
    sys.exit(ReferenceGateway(toy.Log(a.log), rules, cmd).run())


if __name__ == "__main__":
    main()
