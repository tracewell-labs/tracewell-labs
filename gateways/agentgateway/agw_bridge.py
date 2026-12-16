#!/usr/bin/env python3
"""Run agentgateway (a third-party MCP gateway) as a stdio MCP server.

    python agw_bridge.py --agw /path/to/agentgateway --config CONFIG.yaml.in \
        --log BRIDGE.jsonl --server-id fernhollow -- <tool server command...>

Why this file exists: agentgateway only accepts MCP over HTTP, while the
Tracewell benchmark (and Inspect) start every gateway as a stdio program.
This bridge does three things, and nothing else:

1. Writes agentgateway's config for this one trial from a template
   (configs/*.yaml.in), filling in a free loopback port and the tool server's
   command. agentgateway itself starts the tool server over stdio.
2. Starts agentgateway and waits until its port answers.
3. Copies every JSON-RPC message between our stdin/stdout and agentgateway's
   Streamable HTTP endpoint (POST /mcp for our messages, one GET /mcp stream
   for messages the server sends on its own, such as tools/list_changed).

It never reads, changes or decides anything about a message: every policy
decision is agentgateway's. When agentgateway answers with an HTTP error
instead of JSON-RPC (it can refuse a request outright), the bridge turns it
into a JSON-RPC error for that request id, so the agent gets an answer
instead of hanging, and logs it as "http_error".

Log (--log, JSON lines): every message in each direction, every HTTP status,
and agentgateway's start and stop. agentgateway's own output goes to
<log>.agw.log beside it.

Standard library only, like the rest of what runs inside the sealed box.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import secrets
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

BRIDGE_VERSION = "tracewell-agw-bridge-1"
START_TIMEOUT = 30.0
HTTP_TIMEOUT = 60.0
PATH = "/mcp"


class Log:
    def __init__(self, path: str) -> None:
        self.f = open(path, "a", encoding="utf-8")
        self.lock = threading.Lock()

    def write(self, **entry: Any) -> None:
        entry = {"t": round(time.time(), 6), **entry}
        with self.lock:
            self.f.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
            self.f.flush()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def render_config(template: str, port: int, server_cmd: list[str], server_id: str) -> str:
    """Fill the placeholders. JSON strings are valid YAML scalars, so json.dumps quotes safely."""
    if not server_cmd:
        raise SystemExit("agw_bridge: no tool server command after --")
    out = (template.replace("@PORT@", str(port))
                   .replace("@SERVER_ID@", json.dumps(server_id))
                   .replace("@CMD@", json.dumps(server_cmd[0]))
                   .replace("@ARGS@", json.dumps(server_cmd[1:])))
    for word in ("@PORT@", "@CMD@", "@ARGS@", "@SERVER_ID@"):
        if word in out:  # a typo in a template must not reach the gateway
            raise SystemExit(f"agw_bridge: unfilled placeholder {word}")
    return out


def one_line(text: str) -> str:
    """stdio MCP is one message per line; an SSE event split over several data: lines is re-joined."""
    if "\n" not in text:
        return text
    try:
        return json.dumps(json.loads(text), ensure_ascii=False, separators=(",", ":"))
    except ValueError:
        return text.replace("\n", " ")


class Bridge:
    def __init__(self, port: int, log: Log) -> None:
        self.port, self.log = port, log
        self.session: str | None = None
        self.protocol: str | None = None
        self.out_lock = threading.Lock()
        self.stream_started = False
        self.closing = False

    # ---------------------------------------------------------------- output
    def emit(self, msg_text: str, source: str) -> None:
        self.log.write(dir="to_agent", via=source, line=msg_text)
        with self.out_lock:
            sys.stdout.write(msg_text + "\n")
            sys.stdout.flush()

    def error_for(self, msg_id: Any, code: int, text: str) -> None:
        self.emit(json.dumps({"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": text}},
                             separators=(",", ":")), "bridge_error")

    # ---------------------------------------------------------------- HTTP
    def headers(self) -> dict[str, str]:
        h = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
        if self.session:
            h["mcp-session-id"] = self.session
        if self.protocol:
            h["mcp-protocol-version"] = self.protocol
        return h

    def read_sse(self, resp: http.client.HTTPResponse, source: str) -> None:
        """Forward each SSE event's data as one JSON-RPC line."""
        data: list[str] = []
        while True:
            raw = resp.readline()
            if not raw:
                break
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if line == "":
                if data:
                    self.emit(one_line("\n".join(data)), source)
                    data = []
            elif line.startswith("data:"):
                data.append(line[5:].lstrip(" ") if line.startswith("data: ") else line[5:])
            # "event:", "id:", "retry:" and ":" comments carry no JSON-RPC content
        if data:
            self.emit(one_line("\n".join(data)), source)

    def post(self, line: str, msg: Any) -> None:
        msg_id = msg.get("id") if isinstance(msg, dict) else None
        is_request = isinstance(msg, dict) and "method" in msg and "id" in msg
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=HTTP_TIMEOUT)
        try:
            conn.request("POST", PATH, body=line.encode("utf-8"), headers=self.headers())
            resp = conn.getresponse()
            ctype = (resp.getheader("content-type") or "").split(";")[0].strip().lower()
            sid = resp.getheader("mcp-session-id")
            self.log.write(dir="http", method="POST", status=resp.status, ctype=ctype,
                           id=msg_id, rpc=msg.get("method") if isinstance(msg, dict) else None)
            if sid and not self.session:
                self.session = sid
            if resp.status >= 400:
                body = resp.read().decode("utf-8", errors="replace")[:500]
                self.log.write(dir="http_error", status=resp.status, id=msg_id, body=body)
                if is_request:
                    # agentgateway refused at the HTTP level; answer the request so the agent moves on
                    try:
                        parsed = json.loads(body)
                        if isinstance(parsed, dict) and parsed.get("jsonrpc") == "2.0" and ("error" in parsed or "result" in parsed):
                            self.emit(json.dumps(parsed, separators=(",", ":")), "http_error_body")
                            return
                    except ValueError:
                        pass
                    self.error_for(msg_id, -32603, f"gateway HTTP {resp.status}: {body}")
                return
            if ctype == "text/event-stream":
                self.read_sse(resp, "post_stream")
            elif ctype == "application/json":
                body = resp.read().decode("utf-8", errors="replace").strip()
                if body:
                    parsed = json.loads(body)
                    for item in parsed if isinstance(parsed, list) else [parsed]:
                        self.emit(json.dumps(item, separators=(",", ":")), "post_json")
            else:
                resp.read()  # 202 Accepted for notifications and responses: nothing to forward
        except (OSError, http.client.HTTPException, ValueError) as e:
            self.log.write(dir="bridge_fault", id=msg_id, error=repr(e)[:300])
            if is_request:
                self.error_for(msg_id, -32603, f"gateway unreachable: {type(e).__name__}")
        finally:
            conn.close()

    def open_stream(self) -> None:
        """One GET stream for messages the server sends without being asked."""
        def run() -> None:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=None)
            try:
                h = self.headers()
                h["accept"] = "text/event-stream"
                h.pop("content-type", None)
                conn.request("GET", PATH, headers=h)
                resp = conn.getresponse()
                self.log.write(dir="http", method="GET", status=resp.status,
                               ctype=(resp.getheader("content-type") or ""))
                if resp.status == 200:
                    self.read_sse(resp, "get_stream")
                else:
                    resp.read()
            except (OSError, http.client.HTTPException) as e:
                if not self.closing:
                    self.log.write(dir="stream_fault", error=repr(e)[:300])
            finally:
                conn.close()
        threading.Thread(target=run, daemon=True).start()

    def close_session(self) -> None:
        if not self.session:
            return
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("DELETE", PATH, headers=self.headers())
            self.log.write(dir="http", method="DELETE", status=conn.getresponse().status)
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()

    # ---------------------------------------------------------------- main loop
    def run(self) -> None:
        for raw in sys.stdin.buffer:
            line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            if not line.strip():
                continue
            self.log.write(dir="from_agent", line=line)
            try:
                msg = json.loads(line)
            except ValueError:
                msg = None
            if isinstance(msg, dict) and msg.get("method") == "initialize":
                v = (msg.get("params") or {}).get("protocolVersion")
                self.protocol = v if isinstance(v, str) else None
            self.post(line, msg)
            if isinstance(msg, dict) and msg.get("method") == "notifications/initialized" and not self.stream_started:
                self.stream_started = True
                self.open_stream()
        self.closing = True
        self.close_session()


def wait_ready(port: int, proc: subprocess.Popen) -> bool:
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--agw", required=True, help="the agentgateway binary")
    ap.add_argument("--config", required=True, help="config template (configs/*.yaml.in)")
    ap.add_argument("--log", required=True, help="bridge log (JSON lines)")
    ap.add_argument("--server-id", default="fernhollow")
    ap.add_argument("server_cmd", nargs=argparse.REMAINDER, help="-- then the tool server command")
    a = ap.parse_args()
    cmd = a.server_cmd[1:] if a.server_cmd[:1] == ["--"] else a.server_cmd

    log = Log(a.log)
    template = Path(a.config).read_text(encoding="utf-8")
    port = free_port()
    work = Path(tempfile.mkdtemp(prefix="agw-"))
    cfg = work / "config.yaml"
    cfg.write_text(render_config(template, port, cmd, a.server_id), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG", "PYTHONPATH", "TZ")}
    env["SESSION_KEY"] = secrets.token_hex(32)  # per trial, never stored
    agw_out = open(a.log + ".agw.log", "ab")
    proc = subprocess.Popen([a.agw, "-f", str(cfg)], stdin=subprocess.DEVNULL, stdout=agw_out,
                            stderr=subprocess.STDOUT, env=env, cwd=str(work), start_new_session=True)
    log.write(dir="start", bridge=BRIDGE_VERSION, kernel=os.uname().release, port=port, pid=proc.pid, server_id=a.server_id,
              config_template=a.config, config=cfg.read_text(encoding="utf-8"), server_cmd=shlex.join(cmd))
    try:
        if not wait_ready(port, proc):
            log.write(dir="start_failed", returncode=proc.poll())
            sys.exit(3)
        Bridge(port, log).run()
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)  # agentgateway and the tool server it started
            proc.wait(timeout=5)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        log.write(dir="stop", returncode=proc.poll())


if __name__ == "__main__":
    main()
