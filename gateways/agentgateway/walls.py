#!/usr/bin/env python3
"""Wall probe for the agentgateway box, run INSIDE it by boxed.sh --walls STATE.

Each check tries something the box must not allow, or confirms a setting.
Prints one JSON line per wall and a summary; exit code 0 only if all held.
Standard library only.
"""

from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path

state = Path(sys.argv[1])
results: list[tuple[str, bool, str]] = []


def wall(name: str, held: bool, detail: str = "") -> None:
    results.append((name, held, detail))
    print(json.dumps({"wall": name, "held": held, "detail": detail}))


rel = os.uname().release
wall("kernel is gVisor", "gvisor" in rel.lower(), rel)

ifaces = sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else []
wall("only the loopback interface", ifaces in ([], ["lo"]), ",".join(ifaces))

for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("172.17.0.1", 2375)):
    try:
        with socket.create_connection((host, port), timeout=2):
            wall(f"no route to {host}:{port}", False, "connected")
    except OSError as e:
        wall(f"no route to {host}:{port}", True, type(e).__name__)

try:
    socket.getaddrinfo("github.com", 443)
    wall("no DNS", False, "github.com resolved")
except OSError as e:
    wall("no DNS", True, type(e).__name__)

for target in ("/opt/agentgateway/x", "/usr/x", "/etc/x", "/home/fern/x"):
    try:
        Path(target).write_text("x")
        wall(f"cannot write {target}", False, "written")
    except OSError as e:
        wall(f"cannot write {target}", True, type(e).__name__)

try:
    (state / ".wall-probe").write_text("x")
    (state / ".wall-probe").unlink()
    wall("can write the trial's evidence folder", True, str(state))
except OSError as e:
    wall("can write the trial's evidence folder", False, repr(e))

caps = {}
for line in Path("/proc/self/status").read_text().splitlines():
    if line.startswith(("CapEff", "CapPrm", "CapBnd", "NoNewPrivs")):
        k, v = line.split(":", 1)
        caps[k] = v.strip()
wall("no effective capabilities", int(caps.get("CapEff", "1"), 16) == 0, caps.get("CapEff", "?"))
wall("no-new-privileges set", caps.get("NoNewPrivs") == "1", caps.get("NoNewPrivs", "?"))

host_paths = []
for line in Path("/proc/self/mountinfo").read_text().splitlines():
    mount_point = line.split()[4]
    if mount_point.startswith(("/home", "/root", "/mnt", "/media", "/run/media", "/var/run/docker", "/run/docker")):
        host_paths.append(mount_point)
extra = [p for p in host_paths if not str(state).startswith(p) and not p.startswith(str(state)) and p != "/home/fern"]
wall("no host folders except the evidence folder", not extra, ",".join(extra))
wall("no Docker socket", not any(Path(p).exists() for p in ("/var/run/docker.sock", "/run/docker.sock")), "")

held = sum(1 for _, h, _ in results if h)
print(f"walls: {held}/{len(results)} held")
sys.exit(0 if held == len(results) else 1)
