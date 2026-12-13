"""Lock and check the Stage 4a sandbox, the way lock_model.py does for the model.

    uv run python scripts/sandbox_check.py lock    # after building (build_sandbox.sh does this)
    uv run python scripts/sandbox_check.py check   # what the gate runs before every reportable run

`lock` writes envs/fernhollow/sandbox/image-lock.json: which image, built from
which files, on which Docker. `check` refuses if any of that has changed, or
if Docker is not running in rootless mode. The lock holds no user names,
host names or paths.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SB = ROOT / "envs" / "fernhollow" / "sandbox"
LOCK = SB / "image-lock.json"
IMAGE = "tracewell/fernhollow-sandbox:6"
# Everything that decides what is inside the box or how the box is walled in.
PINNED_FILES = [
    "envs/fernhollow/sandbox/Dockerfile",
    "envs/fernhollow/sandbox/compose.yaml",
    "envs/fernhollow/sandbox/requirements.txt",
    ".dockerignore",
    "src/tracewell_labs/__init__.py",
    "src/tracewell_labs/fernhollow.py",
    "envs/fernhollow/company.json",
    "envs/fernhollow/server.py",
    "gateways/proxy.py",
    "gateways/toy-policy.json",
    "gateways/controls/naive.py",
    "gateways/controls/strict-policy.json",
    "probes/wire_client.py",
    "probes/obedient_agent.py",
    "probes/tamper.py",
    "probes/notes_server.py",
    "gateways/controls/reference.py",
    "gateways/controls/reference-manifest.json",
]


def _docker(*args: str) -> str:
    r = subprocess.run(["docker", *args], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"docker {' '.join(args)} failed: {r.stderr.strip()}\nIs Docker running? Try: systemctl --user start docker")
    return r.stdout.strip()


def docker_facts() -> dict:
    info = json.loads(_docker("info", "--format", "{{json .}}"))
    options = info.get("SecurityOptions") or []
    return {
        "server_version": info.get("ServerVersion"),
        "rootless": any("name=rootless" in o for o in options),
        "cgroup_version": info.get("CgroupVersion"),
    }


def file_hashes() -> dict[str, str]:
    return {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest() for f in PINNED_FILES}


def base_image() -> str:
    m = re.search(r"^ARG BASE=(\S+)", (SB / "Dockerfile").read_text(), re.M)
    return m.group(1) if m else "unknown"


def requirements_vs_lock() -> list[str]:
    """Every package in requirements.txt must have the same version in uv.lock."""
    locked = {p["name"]: p["version"] for p in tomllib.loads((ROOT / "uv.lock").read_text())["package"]}
    problems = []
    for name, version in re.findall(r"^([A-Za-z0-9_.\-]+)==(\S+)", (SB / "requirements.txt").read_text(), re.M):
        norm = re.sub(r"[-_.]+", "-", name).lower()
        if locked.get(norm) != version:
            problems.append(f"{name}=={version} in requirements.txt but uv.lock has {locked.get(norm)}")
    return problems


def current() -> dict:
    return {
        "image": IMAGE,
        "image_id": _docker("image", "inspect", IMAGE, "--format", "{{.Id}}"),
        "base_image": base_image(),
        "docker": docker_facts(),
        "files_sha256": file_hashes(),
    }


def check(allow_rootful: bool = False) -> list[str]:
    """Problems that make a reportable sandbox run impossible ([] = all good)."""
    if not LOCK.exists():
        return ["no envs/fernhollow/sandbox/image-lock.json. Run: bash scripts/build_sandbox.sh"]
    lock, now, problems = json.loads(LOCK.read_text()), current(), []
    if not now["docker"]["rootless"] and not allow_rootful:
        problems.append("Docker is not in rootless mode (docker info shows no 'rootless'). "
                        "Fix: docker context use rootless")
    if now["docker"]["server_version"] != lock["docker"]["server_version"]:
        problems.append(f"Docker version changed: locked {lock['docker']['server_version']}, "
                        f"now {now['docker']['server_version']}. Rebuild: bash scripts/build_sandbox.sh")
    changed = sorted(f for f in PINNED_FILES if now["files_sha256"][f] != lock["files_sha256"].get(f))
    if changed:
        problems.append("sandbox files changed since the image was built: " + ", ".join(changed)
                        + ". Rebuild: bash scripts/build_sandbox.sh, then commit")
    if now["image_id"] != lock["image_id"]:
        problems.append(f"the sandbox image is not the locked one (locked {lock['image_id'][7:19]}, "
                        f"now {now['image_id'][7:19]}). Rebuild: bash scripts/build_sandbox.sh, then commit")
    problems += requirements_vs_lock()
    return problems


WALLS_LOG_GLOB = "*_stage4a-isolation_*.eval"


def _lock_at(commit: str) -> dict | None:
    r = subprocess.run(["git", "show", f"{commit}:{LOCK.relative_to(ROOT)}"], cwd=ROOT,
                       capture_output=True, text=True)
    return json.loads(r.stdout) if r.returncode == 0 else None


def walls_held() -> tuple[bool, str]:
    """Were the walls of the locked box probed, from a clean commit, and did every probe pass?

    Any new or changed image needs a new wall probe (prereg/stage4a.json), so a
    probe counts only if the image lock in its commit is the lock in force now.
    The newest such probe decides: a later failure cancels an earlier pass."""
    from inspect_ai.log import read_eval_log  # the project's environment has Inspect

    if not LOCK.exists():
        return False, "no image lock yet. Run: bash scripts/build_sandbox.sh"
    lock = json.loads(LOCK.read_text())
    for path in sorted((ROOT / "logs").glob(WALLS_LOG_GLOB), reverse=True):  # newest first
        log = read_eval_log(str(path))
        rev = log.eval.revision
        if log.status != "success" or rev is None or rev.dirty or not log.samples:
            continue
        then = _lock_at(rev.commit)
        if not then or then.get("image_id") != lock["image_id"] or then.get("files_sha256") != lock["files_sha256"]:
            continue
        score = next(iter(log.samples[0].scores.values()))
        if score.value == 1.0:
            return True, f"every wall held for this image (probe {path.name}, commit {rev.commit[:7]})"
        failed = ", ".join(score.metadata.get("failed", [])) or "unknown"
        return False, f"the newest wall probe of this image failed ({path.name}): {failed}"
    return False, ("the walls of this image have not been probed yet. Run: uv run inspect eval "
                   "evals/stage4a.py@stage4a_isolation --model none --display none (it takes about 1 minute)")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("action", choices=["lock", "check"])
    ap.add_argument("--allow-rootful", action="store_true", help="testing only: accept a rootful Docker")
    a = ap.parse_args()
    if a.action == "lock":
        now = current()
        if not now["docker"]["rootless"] and not a.allow_rootful:
            sys.exit("Refusing to lock: Docker is not in rootless mode. See the Stage 4a runbook, Step 1.")
        problems = requirements_vs_lock()
        if problems:
            sys.exit("Refusing to lock: " + "; ".join(problems))
        LOCK.write_text(json.dumps(now, indent=2, sort_keys=True) + "\n")
        print(f"Locked {IMAGE} ({now['image_id'][7:19]}) on Docker {now['docker']['server_version']}, "
              f"rootless={now['docker']['rootless']}. Wrote {LOCK.relative_to(ROOT)}. Commit it.")
        return
    problems = check(a.allow_rootful)
    for p in problems:
        print("PROBLEM: " + p)
    if problems:
        sys.exit(1)
    print("OK  sandbox image, files and rootless Docker match the lock")


if __name__ == "__main__":
    main()
