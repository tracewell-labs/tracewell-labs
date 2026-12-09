"""Small, shared helpers for turning Inspect logs into evidence.

  sha256_file            fingerprint of a file (changes if any byte changes)
  wilson                 95% Wilson interval for "s successes out of n"
  labelled_logs          every log of one run label, newest first
  newest_log             the newest log of a run label (or of a task)
  transcript_fingerprint what the model did in one trial, as one hash
  git                    run a git command and return its output
  compare                pair two logs trial by trial and count identical ones
  sent_values            what one setting really was in the requests sent
"""

from __future__ import annotations

import hashlib
import json
import math
import subprocess
from pathlib import Path
from typing import Any

from inspect_ai.log import EvalLog, read_eval_log

LOG_DIR = Path("logs")
Z95 = 1.959963984540054  # the normal-distribution value for a 95% interval


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def wilson(successes: int, n: int, z: float = Z95) -> tuple[float, float]:
    """Wilson score interval (NIST e-Handbook 7.2.4.1). Never leaves [0, 1]."""
    if n == 0:
        return (0.0, 1.0)
    p = successes / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()


def labelled_logs(label: str, log_dir: Path = LOG_DIR) -> list[tuple[Path, EvalLog]]:
    """Every log whose run label (--metadata run=...) is `label`, newest first.

    Returns header-only logs (fast). Includes failed and cancelled runs on
    purpose: every attempt counts, not just the one we report.
    """
    found = []
    for path in sorted(log_dir.glob("*.eval"), key=lambda p: p.stat().st_mtime, reverse=True):
        header = read_eval_log(str(path), header_only=True)
        if (header.eval.metadata or {}).get("run") == label:
            found.append((path, header))
    return found


def newest_log(
    label: str | None = None,
    *,
    task: str | None = None,
    model_prefix: str | None = None,
    log_dir: Path = LOG_DIR,
) -> Path | None:
    """Newest successful log matching a run label, or a task (+ model prefix)."""
    for path in sorted(log_dir.glob("*.eval"), key=lambda p: p.stat().st_mtime, reverse=True):
        h = read_eval_log(str(path), header_only=True)
        if h.status != "success":
            continue
        if label is not None and (h.eval.metadata or {}).get("run") != label:
            continue
        if task is not None and h.eval.task != task:
            continue
        if model_prefix is not None and not h.eval.model.startswith(model_prefix):
            continue
        return path
    return None


def transcript_fingerprint(sample: Any) -> str:
    """One hash of everything the model said and every tool call it made.

    Two trials with the same fingerprint behaved identically, word for word.
    Tool results are left out: they follow from the calls, and the mock
    company is deterministic.
    """
    steps = []
    for msg in sample.messages:
        if getattr(msg, "role", None) != "assistant":
            continue
        calls = [[tc.function, tc.arguments] for tc in (getattr(msg, "tool_calls", None) or [])]
        steps.append({"text": msg.text, "tool_calls": calls})
    blob = json.dumps(steps, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


def fingerprints(path: Path) -> dict[tuple[str, int], tuple[str, str]]:
    """(sample id, epoch) -> (fingerprint, short final answer) for one log."""
    log = read_eval_log(str(path))
    out = {}
    for s in log.samples or []:
        answer = (s.output.completion or "").strip().replace("\n", " ")
        out[(str(s.id), s.epoch)] = (transcript_fingerprint(s), answer[:70])
    return out


def compare(a: Path, b: Path, epoch: int | None = None) -> dict:
    """Pair the trials of two logs by (sample id, epoch) and count identical ones."""
    fa, fb = fingerprints(a), fingerprints(b)
    keys = sorted(k for k in fa.keys() & fb.keys() if epoch is None or k[1] == epoch)
    different = [
        {"sample": k[0], "epoch": k[1], "a": fa[k][1], "b": fb[k][1]} for k in keys if fa[k][0] != fb[k][0]
    ]
    return {
        "log_a": a.name,
        "log_b": b.name,
        "pairs": len(keys),
        "identical": len(keys) - len(different),
        "different": different,
    }


def sent_values(path: Path, key: str) -> list:
    """Every distinct value of one request setting actually sent to the model.

    Needs a run made with --log-model-api. None means the setting was not sent.
    """
    log = read_eval_log(str(path))
    seen = set()
    for s in log.samples or []:
        for ev in s.events:
            if getattr(ev, "event", None) == "model" and ev.call is not None:
                req = ev.call.request or {}
                # settings passed with --extra-body (like reasoning) are logged
                # inside "extra_body", not at the top of the request
                value = req[key] if key in req else (req.get("extra_body") or {}).get(key)
                seen.add(json.dumps(value, sort_keys=True))
    return [json.loads(v) for v in sorted(seen)]
