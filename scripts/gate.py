"""Pre-run gate: refuse to start a run whose result we could not stand behind.

Checks, in order:
  1. git working tree is clean (Inspect logs the commit, so the commit must
     be the whole truth about the code; untracked files count too)
  2. uv.lock matches pyproject.toml (the Python environment is pinned)
  3. the model still matches its lock (digest and Ollama version)
  4. the model sits on GPU/CPU the same way as when it was locked (a
     different split is a different configuration and may change outputs)
  5. with --sandbox (Stage 4+): Docker is rootless and the sandbox image is
     the locked one, built from the files in this commit
  6. with --sandbox and a model (or --walls): the walls of that image were
     probed from a clean commit and every probe passed. A new or changed image
     must pass the wall probes again before any model runs in it.

Usage (from the repo root):
    uv run python scripts/gate.py tw-qwen3.5-4b-ctx8k
    uv run python scripts/gate.py tw-qwen3.5-4b-ctx8k --practice   # warn, don't refuse
    uv run python scripts/gate.py tw-qwen3.5-4b-ctx8k --sandbox    # Stage 4+: also check the sandbox
    uv run python scripts/gate.py none --sandbox                   # scripted runs: no model to check
    uv run python scripts/gate.py none --sandbox --walls           # also require the wall probe
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lock_model as lm  # noqa: E402
import sandbox_check  # noqa: E402

SPLIT_TOLERANCE_POINTS = 2.0


def main() -> None:
    p = argparse.ArgumentParser(description="pre-run gate")
    p.add_argument("model")
    p.add_argument("--practice", action="store_true", help="report problems but do not refuse")
    p.add_argument("--sandbox", action="store_true", help="also check rootless Docker and the sandbox image")
    p.add_argument("--walls", action="store_true",
                   help="with --sandbox: also require a passing wall probe of this image (automatic with a model)")
    a = p.parse_args()
    problems: list[str] = []

    status = subprocess.run(["git", "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    if status:
        problems.append("git tree is not clean:\n      " + status.replace("\n", "\n      ")
                        + "\n    Fix: commit these files (git add ... && git commit), then re-run the gate.")
    else:
        commit = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        print(f"OK  git clean at {commit}")

    lock_check = subprocess.run(["uv", "lock", "--check"], capture_output=True, text=True)
    if lock_check.returncode != 0:
        problems.append("uv.lock does not match pyproject.toml. Fix: uv lock, then commit uv.lock.")
    else:
        print("OK  uv.lock matches pyproject.toml")

    if a.model == "none":
        print("--  no model (scripted agents only): model checks skipped")
    else:
        if not lm.LOCK_FILE.exists():
            sys.exit("No models/model-lock.json. Run scripts/lock_model.py lock first.")
        entry = json.loads(lm.LOCK_FILE.read_text()).get("models", {}).get(a.model)
        if not entry:
            sys.exit(f"{a.model} is not in {lm.LOCK_FILE}.")
        digest, version = lm.find_tag(a.model).get("digest"), lm.ollama_version()
        if digest != entry["digest"]:
            problems.append(f"model digest changed: locked {entry['digest'][:12]}, now {digest[:12]}")
        if version != entry["ollama_version"]:
            problems.append(f"Ollama version changed: locked {entry['ollama_version']}, now {version}")
        if digest == entry["digest"] and version == entry["ollama_version"]:
            print(f"OK  model digest {digest[:12]}... and Ollama {version} match the lock")

        locked = (entry.get("memory_split") or {}).get("gpu_share_percent")
        now = lm.loaded_split(a.model).get("gpu_share_percent")
        if locked is None or now is None:
            problems.append(f"could not compare GPU share (locked {locked}, now {now})")
        elif abs(now - locked) > SPLIT_TOLERANCE_POINTS:
            problems.append(f"GPU share changed: locked {locked}%, now {now}%. Close GPU-heavy apps, or re-lock if intended.")
        else:
            print(f"OK  GPU share {now}% (locked {locked}%)")

    if a.sandbox:
        sandbox_problems = sandbox_check.check()
        problems += sandbox_problems
        if not sandbox_problems:
            print("OK  rootless Docker; sandbox image and its files match the lock")
        if a.model != "none" or a.walls:
            held, why = sandbox_check.walls_held()
            if held:
                print(f"OK  {why}")
            else:
                problems.append(why)

    if problems:
        print("\n" + ("PRACTICE RUN ONLY:" if a.practice else "REFUSE:"))
        for prob in problems:
            print("  - " + prob)
        if not a.practice:
            sys.exit(1)
    else:
        print("\nGATE PASSED: safe to run a reportable eval.")


if __name__ == "__main__":
    main()
