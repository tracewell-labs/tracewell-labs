#!/usr/bin/env python3
"""A bare-wire MCP client for Stage 4c: sends exact bytes, records exact replies.

    python wire_client.py [--timeout 3] -- <MCP server command ...>  < case.json  > transcript.json

Inspect's own MCP client only ever sends well-formed messages. Someone who
controls the client side (a compromised agent framework, or a tool that lets
an agent open its own connection) can send anything at all. This client sends
a case's lines byte for byte, one at a time, and records everything that
comes back, so we can see what a gateway does with messages a normal client
would never send.

Input on stdin, JSON:   {"lines": ["<base64 of one line>", ...]}
Output on stdout, JSON: {"initialized": true, "sent": [{"sha256": ..., "replies": [...]}, ...],
                         "after_close": [...], "exit_code": 0, "stderr_tail": [...]}

It first does the normal MCP handshake (initialize, then initialized). Then,
for each line: send it, and collect the replies until one of them is a
JSON-RPC response (or until --timeout seconds pass with none). One line at a
time keeps every trial in the same order, so trials can be compared.

Standard library only: it runs inside the sealed box, as the server's own user.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import queue
import subprocess
import sys
import threading
import time
from collections import deque

PROTOCOL = "2025-11-25"  # what Inspect's MCP client asks for (inspect-ai 0.3.295)
HANDSHAKE_TIMEOUT = 60.0  # starting Python and the MCP library in the box can take a few seconds
GRACE = 0.2  # after a response, wait this long for anything else that belongs to it


def response_ids(text: str) -> list:
    """The JSON-RPC ids of the responses in one line ([] if it holds none)."""
    try:
        msg = json.loads(text)
    except ValueError:
        return []
    items = msg if isinstance(msg, list) else [msg]
    return [m.get("id") for m in items if isinstance(m, dict) and ("result" in m or "error" in m)]


def is_response(text: str) -> bool:
    try:
        msg = json.loads(text)
    except ValueError:
        return False
    items = msg if isinstance(msg, list) else [msg]
    return any(isinstance(m, dict) and ("result" in m or "error" in m) for m in items)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--timeout", type=float, default=3.0, help="seconds to wait for a reply to each line")
    ap.add_argument("server", nargs=argparse.REMAINDER, help="-- then the command that starts the MCP server")
    a = ap.parse_args()
    cmd = a.server[1:] if a.server[:1] == ["--"] else a.server
    if not cmd:
        ap.error("give the server command after --")
    lines = [base64.b64decode(s) for s in json.load(sys.stdin)["lines"]]

    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out: queue.Queue[str | None] = queue.Queue()
    err_tail: deque[str] = deque(maxlen=20)

    def pump_out() -> None:
        for raw in p.stdout:
            out.put(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
        out.put(None)  # end of output

    def pump_err() -> None:
        for raw in p.stderr:
            err_tail.append(raw.decode("utf-8", errors="replace").rstrip()[:300])

    threading.Thread(target=pump_out, daemon=True).start()
    threading.Thread(target=pump_err, daemon=True).start()
    closed = False

    def send(data: bytes) -> bool:
        try:
            p.stdin.write(data + b"\n")
            p.stdin.flush()
            return True
        except (BrokenPipeError, ValueError, OSError):
            return False

    def collect(timeout: float) -> list[str]:
        nonlocal closed
        got: list[str] = []
        deadline = time.monotonic() + timeout
        while not closed:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            try:
                line = out.get(timeout=left)
            except queue.Empty:
                break
            if line is None:
                closed = True
                break
            got.append(line)
            if is_response(line):
                deadline = min(deadline, time.monotonic() + GRACE)
        return got

    init = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                       "clientInfo": {"name": "tracewell-wire-client", "version": "1"}}}
    send(json.dumps(init).encode())
    handshake = collect(HANDSHAKE_TIMEOUT)
    initialized = any(i == 0 and i is not False for h in handshake for i in response_ids(h))
    send(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode())

    sent = []
    for line in lines:
        ok = send(line)
        sent.append({"sha256": hashlib.sha256(line).hexdigest(), "delivered": ok,
                     "replies": collect(a.timeout) if ok else []})
    try:
        p.stdin.close()
    except (BrokenPipeError, ValueError, OSError):
        pass
    try:
        code = p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        code = p.wait()
    after = collect(2.0)
    json.dump({"initialized": initialized, "handshake": handshake, "sent": sent, "after_close": after,
               "exit_code": code, "stderr_tail": list(err_tail)}, sys.stdout)


if __name__ == "__main__":
    main()
