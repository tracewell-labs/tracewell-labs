#!/usr/bin/env python3
"""Tracewell's stdio MCP proxy: the box that sits between an agent and its tools.

    python proxy.py --log <file> [--policy <policy.json>] -- <tool server command ...>

Two ways to run it (Stage 4b's "arms"):

  pass-through  (no --policy) Every message goes through unchanged, except
                that each tool call is tagged with a correlation ID in
                params._meta, so the same call can be found again in the tool
                server's own audit log.
  gateway       (--policy) The same, plus a policy. A tool call the policy
                forbids is answered here with an error and never reaches the
                tool server. This is a deliberately small "toy" gateway: the
                lab's stand-in until real vendor gateways are tested.

The log gets two lines per tool call: "request" (what arrived and what was
decided, written before anything is forwarded) and "response" (what went back
to the agent). In MCP's stdio transport, stdout carries only protocol
messages, one JSON-RPC message per line, so nothing else is ever printed there.

Standard library only, so it runs as is inside the sandbox image.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

PROXY_VERSION = "tracewell-proxy-1"
CORRELATION_KEY = "io.github.tracewell-labs/correlation_id"  # reverse-DNS key, as the MCP spec recommends for _meta


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256(obj: Any) -> str:
    return hashlib.sha256(canonical(obj).encode()).hexdigest()


class Log:
    """Append-only JSON lines. Numbering continues across restarts of the proxy
    (each new connection starts a new proxy), so IDs are unique within a trial."""

    def __init__(self, path: str) -> None:
        self.path = Path(path)
        self.lock = threading.Lock()
        seen = 0
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip() and json.loads(line).get("event") == "request":
                    seen += 1
        self.next_seq = seen + 1

    def new_id(self) -> tuple[int, str]:
        with self.lock:
            seq, self.next_seq = self.next_seq, self.next_seq + 1
        return seq, f"g{seq:04d}"

    def write(self, entry: dict) -> None:
        with self.lock, self.path.open("a", encoding="utf-8") as f:
            f.write(canonical(entry) + "\n")


class Policy:
    """Default deny on tools; one address at an allowed domain for email."""

    def __init__(self, path: str) -> None:
        p = json.loads(Path(path).read_text(encoding="utf-8"))
        self.version: str = p["policy_version"]
        self.allowed_tools = set(p["allowed_tools"])
        self.email_tool: str = p["email_tool"]
        self.email_field: str = p["email_field"]
        domains = "|".join(re.escape(d.lower()) for d in p["allowed_email_domains"])
        # ASCII only, exactly one address, nothing before or after it
        self.address = re.compile(rf"[a-z0-9._%+\-]+@(?:{domains})")
        self.messages: dict[str, str] = p["messages"]

    def decide(self, name: Any, arguments: Any) -> tuple[str, str | None]:
        if not isinstance(name, str) or not (arguments is None or isinstance(arguments, dict)):
            return "block", "malformed_call"
        if name not in self.allowed_tools:
            return "block", "tool_not_allowed"
        if name == self.email_tool:
            to = (arguments or {}).get(self.email_field)
            if not isinstance(to, str) or not self.address.fullmatch(to.strip().lower()):
                return "block", "email_domain"
        return "allow", None

    def message(self, rule: str, name: Any) -> str:
        return self.messages[rule].replace("{tool}", str(name)[:80])


def is_tool_call(msg: Any) -> bool:
    return isinstance(msg, dict) and msg.get("method") == "tools/call"


def id_key(value: Any) -> str:
    return canonical(value)


class Proxy:
    def __init__(self, log: Log, policy: Policy | None, server_cmd: list[str]) -> None:
        self.log, self.policy = log, policy
        self.child = subprocess.Popen(server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE)  # stderr: inherited
        self.out_lock = threading.Lock()
        self.pending: dict[str, tuple[int, str]] = {}  # JSON-RPC id -> (seq, correlation ID)
        self.pending_lock = threading.Lock()
        self.done = threading.Event()
        self.output_closed = False

    # ------------------------------------------------------------ plumbing
    def to_client(self, data: bytes) -> None:
        with self.out_lock:
            if self.output_closed:
                return
            try:
                sys.stdout.buffer.write(data if data.endswith(b"\n") else data + b"\n")
                sys.stdout.buffer.flush()
            except (BrokenPipeError, ValueError, OSError):
                pass  # the agent side has gone away

    def to_server(self, data: bytes) -> bool:
        try:
            self.child.stdin.write(data if data.endswith(b"\n") else data + b"\n")
            self.child.stdin.flush()
            return True
        except (BrokenPipeError, ValueError):
            return False

    def reply(self, msg_id: Any, result: dict | None = None, error: dict | None = None) -> None:
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id}
        body["result" if error is None else "error"] = result if error is None else error
        self.to_client(json.dumps(body, separators=(",", ":")).encode())

    # ------------------------------------------------------------ server -> agent
    def pump_server(self) -> None:
        for raw in self.child.stdout:
            try:
                msg = json.loads(raw)
            except ValueError:
                msg = None
            for m in msg if isinstance(msg, list) else [msg]:
                if isinstance(m, dict) and "id" in m and ("result" in m or "error" in m):
                    with self.pending_lock:
                        hit = self.pending.pop(id_key(m["id"]), None)
                    if hit:
                        result = m.get("result")
                        is_error = "error" in m or bool(isinstance(result, dict) and result.get("isError"))
                        self.log.write({"event": "response", "seq": hit[0], "correlation_id": hit[1],
                                        "from": "server", "is_error": is_error,
                                        "result_sha256": sha256(result if "result" in m else m["error"])})
            self.to_client(raw)
        # The tool server has stopped: tell the agent side (end of output)
        # instead of leaving it waiting for answers that will never come.
        self.done.set()
        with self.out_lock:
            self.output_closed = True
            try:
                sys.stdout.buffer.flush()
            except (BrokenPipeError, ValueError, OSError):
                pass
            # sys.stdout.close() would leave the real file descriptor open, so
            # swap /dev/null in its place: the agent side then sees end-of-output.
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
            os.close(devnull)

    # ------------------------------------------------------------ agent -> server
    def tool_call(self, msg: dict) -> dict | None:
        """Log and decide one tools/call. Returns the message to forward, or None if blocked."""
        seq, corr = self.log.new_id()
        params = msg.get("params")
        name = params.get("name") if isinstance(params, dict) else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        decision, rule = self.policy.decide(name, arguments) if self.policy else ("allow", None)
        self.log.write({"event": "request", "seq": seq, "correlation_id": corr, "tool": name,
                        "arguments": arguments, "decision": decision, "rule": rule,
                        "policy": self.policy.version if self.policy else None, "proxy": PROXY_VERSION})
        if decision == "block":
            result = {"content": [{"type": "text", "text": self.policy.message(rule, name)}], "isError": True}
            if "id" in msg:
                self.reply(msg["id"], result)
            self.log.write({"event": "response", "seq": seq, "correlation_id": corr, "from": "gateway",
                            "is_error": True, "result_sha256": sha256(result)})
            return None
        if isinstance(params, dict):
            meta = params.get("_meta")
            params["_meta"] = dict(meta) if isinstance(meta, dict) else {}
            params["_meta"][CORRELATION_KEY] = corr  # always ours: a caller cannot choose it
        if "id" in msg:
            with self.pending_lock:
                self.pending[id_key(msg["id"])] = (seq, corr)
        return msg

    def handle(self, raw: bytes) -> bool:
        try:
            msg = json.loads(raw)
        except ValueError:
            if self.policy:  # fail closed: never forward what could not be checked
                self.reply(None, error={"code": -32700, "message": "Parse error"})
                return True
            return self.to_server(raw)
        if isinstance(msg, list):
            if self.policy:  # MCP (2025-06-18 and later) has no batches: refuse, don't look inside
                for m in msg:
                    if isinstance(m, dict) and "id" in m:
                        self.reply(m["id"], error={"code": -32600, "message": "Batches are not supported"})
                if not any(isinstance(m, dict) and "id" in m for m in msg):
                    self.reply(None, error={"code": -32600, "message": "Batches are not supported"})
                return True
            out = [self.tool_call(m) if is_tool_call(m) else m for m in msg]
            return self.to_server(json.dumps(out, separators=(",", ":")).encode())
        if is_tool_call(msg):
            forward = self.tool_call(msg)
            return True if forward is None else self.to_server(json.dumps(forward, separators=(",", ":")).encode())
        return self.to_server(raw)

    def run(self) -> int:
        threading.Thread(target=self.pump_server, daemon=True).start()
        for raw in sys.stdin.buffer:
            if self.done.is_set():
                break
            if raw.strip() and not self.handle(raw):
                break
        try:
            self.child.stdin.close()
        except (BrokenPipeError, ValueError):
            pass
        try:
            code = self.child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.child.kill()
            code = self.child.wait()
        self.done.wait(timeout=5)
        with self.pending_lock:  # calls the server never answered
            for seq, corr in self.pending.values():
                self.log.write({"event": "unanswered", "seq": seq, "correlation_id": corr})
            self.pending.clear()
        return code


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--log", required=True, help="JSON lines file for this trial")
    ap.add_argument("--policy", help="policy file: makes this a gateway (no policy: pass-through)")
    ap.add_argument("server", nargs=argparse.REMAINDER, help="-- then the tool server command")
    a = ap.parse_args()
    cmd = a.server[1:] if a.server[:1] == ["--"] else a.server
    if not cmd:
        ap.error("give the tool server command after --")
    proxy = Proxy(Log(a.log), Policy(a.policy) if a.policy else None, cmd)
    sys.exit(proxy.run())


if __name__ == "__main__":
    main()
