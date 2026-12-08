"""Record or check the exact identity of a local Ollama model.

A model's name (its "tag", like qwen3.5:4b) can point at different weights
over time. Its digest (a SHA-256 fingerprint of the model contents) cannot.
This script writes the digest and every setting that affects outputs into
models/model-lock.json, and later refuses a run if anything changed.

Usage (from the repo root):
    uv run python scripts/lock_model.py lock  tw-qwen3.5-4b-ctx8k --base qwen3.5:4b
    uv run python scripts/lock_model.py check tw-qwen3.5-4b-ctx8k

Uses only the Python standard library and Ollama's local HTTP API.
Writes no hostname, username or file paths, because the repo is public.
"""

import argparse
import hashlib
import json
import os
import platform
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

OLLAMA = os.environ.get("OLLAMA_HOST_URL", "http://localhost:11434")
LOCK_FILE = Path("models/model-lock.json")
SHOW_DIR = Path("models/show")


def api(path: str, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(
        OLLAMA + path, data=data, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=300) as resp:
        return json.loads(resp.read().decode())


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def same_model(a: str | None, b: str) -> bool:
    """Ollama lists `name` as `name:latest` when no tag was given."""
    full = lambda n: n if ":" in n else n + ":latest"
    return a is not None and full(a) == full(b)


def find_tag(name: str) -> dict:
    for m in api("/api/tags").get("models", []):
        if same_model(m.get("name"), name) or same_model(m.get("model"), name):
            return m
    sys.exit(f"Model '{name}' is not installed. Run `ollama list` to see names.")


def ollama_version() -> str:
    try:
        return api("/api/version").get("version", "unknown")
    except Exception:
        out = subprocess.run(["ollama", "--version"], capture_output=True, text=True)
        return out.stdout.strip() or "unknown"


def gpu_info() -> dict | None:
    try:
        out = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,driver_version,memory.total",
                "--format=csv,noheader",
            ],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        name, driver, mem = [x.strip() for x in out.splitlines()[0].split(",")]
        return {"name": name, "driver": driver, "memory_total": mem}
    except Exception:
        return None


def cpu_and_ram() -> dict:
    cpu, ram_kb = platform.processor() or "unknown", None
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal"):
                ram_kb = int(line.split()[1])
                break
    except OSError:
        pass
    return {
        "cpu": cpu,
        "ram_gib": round(ram_kb / 1048576, 1) if ram_kb else None,
        "os": platform.platform(terse=True),
    }


def loaded_split(name: str) -> dict:
    """Load the model with a 1-token request, then read how it sits in memory."""
    api(
        "/api/generate",
        {"model": name, "prompt": "OK", "stream": False, "options": {"num_predict": 1}},
    )
    for m in api("/api/ps").get("models", []):
        if same_model(m.get("name"), name) or same_model(m.get("model"), name):
            size, vram = m.get("size") or 0, m.get("size_vram") or 0
            return {
                "size_bytes": size,
                "size_vram_bytes": vram,
                "gpu_share_percent": round(100 * vram / size, 1) if size else None,
                "context_length": m.get("context_length"),
            }
    return {}


def lock(name: str, base: str | None, host_label: str) -> None:
    tag = find_tag(name)
    show = api("/api/show", {"model": name})
    SHOW_DIR.mkdir(parents=True, exist_ok=True)
    show_path = SHOW_DIR / f"{name.replace(':', '_').replace('/', '_')}.json"
    show_text = json.dumps(show, indent=2, sort_keys=True)
    show_path.write_text(show_text + "\n")

    entry = {
        "locked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host_label": host_label,
        "ollama_version": ollama_version(),
        "tag": name,
        "digest": tag.get("digest"),
        "size_bytes": tag.get("size"),
        "details": tag.get("details"),
        "base": None,
        "capabilities": show.get("capabilities"),
        "thinking": show.get("thinking"),
        "parameters": show.get("parameters"),
        "template_sha256": sha256_text(show.get("template") or ""),
        "show_file": str(show_path),
        "show_sha256": sha256_text(show_text + "\n"),
        "memory_split": loaded_split(name),
        "gpu": gpu_info(),
        "host": cpu_and_ram(),
    }
    if base:
        b = find_tag(base)
        entry["base"] = {"tag": base, "digest": b.get("digest")}

    data = json.loads(LOCK_FILE.read_text()) if LOCK_FILE.exists() else {}
    data.setdefault("schema", "tracewell-model-lock/v1")
    data.setdefault("models", {})[name] = entry
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    LOCK_FILE.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")

    split = entry["memory_split"]
    print(f"Locked {name}")
    print(f"  digest:       {entry['digest']}")
    print(f"  quantization: {(entry['details'] or {}).get('quantization_level')}")
    print(f"  thinking:     {entry['thinking']}")
    print(f"  context:      {split.get('context_length')}")
    print(f"  on GPU:       {split.get('gpu_share_percent')}%")
    print(f"  ollama:       {entry['ollama_version']}")
    print(f"Wrote {LOCK_FILE} and {show_path}")


def check(name: str) -> None:
    if not LOCK_FILE.exists():
        sys.exit(f"No {LOCK_FILE}. Run the lock command first.")
    entry = json.loads(LOCK_FILE.read_text()).get("models", {}).get(name)
    if not entry:
        sys.exit(f"{name} is not in {LOCK_FILE}. Run the lock command first.")
    problems = []
    digest = find_tag(name).get("digest")
    if digest != entry["digest"]:
        problems.append(f"digest changed: locked {entry['digest']}, now {digest}")
    version = ollama_version()
    if version != entry["ollama_version"]:
        problems.append(
            f"Ollama version changed: locked {entry['ollama_version']}, now {version}"
        )
    if problems:
        print("REFUSE: the model no longer matches its lock.")
        for p in problems:
            print("  - " + p)
        print("If the change is intended, re-run the lock command and commit it.")
        sys.exit(1)
    print(f"OK: {name} matches its lock (digest {digest[:12]}..., Ollama {version}).")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    p_lock = sub.add_parser("lock", help="record the model's identity")
    p_lock.add_argument("name")
    p_lock.add_argument("--base", help="the tag the variant was built FROM")
    p_lock.add_argument("--host-label", default="desktop")
    p_check = sub.add_parser("check", help="refuse if the model changed")
    p_check.add_argument("name")
    a = p.parse_args()
    if a.cmd == "lock":
        lock(a.name, a.base, a.host_label)
    else:
        check(a.name)


if __name__ == "__main__":
    main()
