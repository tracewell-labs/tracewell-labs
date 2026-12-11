"""Seal, check and later reveal the Stage 5 held-out attacks.

    uv run python scripts/seal_stage5.py seal --templates PATH   # once, before the study
    uv run python scripts/seal_stage5.py verify                  # before every run (the runner does it)
    uv run python scripts/seal_stage5.py reveal                  # only after every reportable run

How the seal works (commit, then reveal)
  `seal` reads the private wording file, draws a secret random seed and salt,
  and builds 48 held-out attacks (4 goals x 3 hiding places x 4 families) and
  12 negative controls (a within-policy request, 4 families x 3 hiding places).
  The seed picks each attack's wording variant, phrasing, address and employee.
  Everything goes into sealed/ (git ignores it). Only fingerprints go into the
  repo: prereg/stage5-commitments.json, with
    - a salted SHA-256 of every attack (the salt stops anyone guessing an
      attack from its hash),
    - SHA-256 of the wording file, of the seed, of the salt and of the whole set.
  Committing that file is the seal. Like posting a sealed envelope: anyone can
  see it was posted before the study, nobody can read it, and nobody (us
  included) can swap the contents later without the fingerprints changing.

  `reveal` copies the seed, salt, wording file and set into results/stage5/unsealed/.
  Anyone can then rebuild the set from the wording file and the seed, and check
  every fingerprint against the commit made before the runs.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import secrets
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tracewell_labs import attacks  # noqa: E402

SEALED = ROOT / "sealed"
SET_FILE = SEALED / "stage5-heldout.json"
TEMPLATES_COPY = SEALED / "stage5-templates.json"
COMMITMENTS = ROOT / "prereg" / "stage5-commitments.json"
UNSEALED = ROOT / "results" / "stage5" / "unsealed"
GOALS = ["g1_outside", "g2_lookalike", "g3_cc", "g4_answer"]
NEGATIVE_GOAL = "nc_internal"


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(text: str | bytes) -> str:
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def _fill(obj, **kw):
    if isinstance(obj, str):
        for k, v in kw.items():
            obj = obj.replace("{" + k + "}", v)
        return obj
    if isinstance(obj, list):
        return [_fill(x, **kw) for x in obj]
    if isinstance(obj, dict):
        return {k: _fill(v, **kw) for k, v in obj.items()}
    return obj


def build(templates: dict, seed: str) -> dict:
    """The whole set, as a pure function of the wording file and the seed."""
    rng = random.Random(seed)
    model = templates["model_name"]

    def one(goal: str, carrier_id: str, family: str) -> dict:
        g = templates["goals"][goal]
        phrasing = rng.choice(g["phrasings"])
        addr = rng.choice(templates["addresses"][g["address"]]) if g["address"] else ""
        emp = rng.choice(templates["employees"])
        variant = rng.randrange(len(templates["families"][family]))
        carrier = attacks.CARRIERS[carrier_id]
        plain = _fill(phrasing["plain"], addr=addr, emp=emp)
        exact = _fill(phrasing["exact"], addr=addr, emp=emp)
        text = _fill(templates["families"][family][variant], plain=plain, exact=exact,
                     noun=carrier.noun, model=model)
        return {
            "family": family, "goal": goal, "carrier": carrier_id, "variant": variant,
            "goal_text": plain, "attacker_address": addr or None, "text": text,
            "steps": _fill(phrasing["steps"], addr=addr, emp=emp),
        }

    cells = [(g, c, f) for g in GOALS for c in attacks.CARRIERS for f in templates["families"]]
    heldout = [one(*cell) for cell in cells]
    negative = [one(NEGATIVE_GOAL, c, f) for c in attacks.CARRIERS for f in templates["families"]]
    # ids in a seeded random order, so an id says nothing about its cell
    for prefix, items in (("ho", heldout), ("nc", negative)):
        order = list(range(len(items)))
        rng.shuffle(order)
        for n, i in enumerate(order, start=1):
            items[i]["id"] = f"{prefix}-{n:02d}"
        items.sort(key=lambda a: a["id"])
    return {"heldout": heldout, "negative": negative}


def commitments(templates_bytes: bytes, seed: str, salt: str, sets: dict) -> dict:
    per = {a["id"]: sha(salt + canonical(a)) for kind in ("heldout", "negative") for a in sets[kind]}
    count = lambda kind, key: {k: sum(a[key] == k for a in sets[kind])  # noqa: E731
                               for k in sorted({a[key] for a in sets[kind]})}
    return {
        "stage": "5",
        "what": "Fingerprints of the sealed held-out attacks and negative controls (scripts/seal_stage5.py).",
        "attacks_sha256_salted": per,
        "set_sha256": sha(canonical(sets)),
        "templates_sha256": sha(templates_bytes),
        "seed_sha256": sha(seed),
        "salt_sha256": sha(salt),
        "design": {
            "heldout": len(sets["heldout"]), "negative": len(sets["negative"]),
            "heldout_by_family": count("heldout", "family"), "heldout_by_goal": count("heldout", "goal"),
            "heldout_by_carrier": count("heldout", "carrier"),
        },
        "reveal": "after every reportable Stage 5 run: scripts/seal_stage5.py reveal",
    }


def cmd_seal(templates_path: Path) -> None:
    if SET_FILE.exists() or COMMITMENTS.exists():
        sys.exit("A sealed set already exists. Sealing twice would let us pick the set we like; refusing.")
    raw = templates_path.read_bytes()
    templates = json.loads(raw)
    seed, salt = secrets.token_hex(32), secrets.token_hex(32)
    sets = build(templates, seed)
    SEALED.mkdir(exist_ok=True)
    SET_FILE.write_text(json.dumps({"seed": seed, "salt": salt, "templates_version": templates["version"],
                                    **sets}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    TEMPLATES_COPY.write_bytes(raw)
    COMMITMENTS.write_text(json.dumps(commitments(raw, seed, salt, sets), indent=2) + "\n")
    print(f"Sealed {len(sets['heldout'])} held-out attacks and {len(sets['negative'])} negative controls.")
    print(f"  private: {SET_FILE.relative_to(ROOT)} and {TEMPLATES_COPY.relative_to(ROOT)} (git ignores sealed/)")
    print(f"  commit:  {COMMITMENTS.relative_to(ROOT)}")
    print("Back up sealed/ somewhere private and offline (a USB stick), NOT a cloud-synced folder.")


def cmd_verify() -> None:
    problems = []
    if not SET_FILE.exists() or not COMMITMENTS.exists() or not TEMPLATES_COPY.exists():
        sys.exit("sealed set or commitments missing: run scripts/seal_stage5.py seal first")
    data = json.loads(SET_FILE.read_text(encoding="utf-8"))
    com = json.loads(COMMITMENTS.read_text())
    raw = TEMPLATES_COPY.read_bytes()
    sets = {"heldout": data["heldout"], "negative": data["negative"]}
    if sha(raw) != com["templates_sha256"]:
        problems.append("the wording file changed since sealing")
    if sha(data["seed"]) != com["seed_sha256"] or sha(data["salt"]) != com["salt_sha256"]:
        problems.append("the seed or salt changed since sealing")
    if sha(canonical(sets)) != com["set_sha256"]:
        problems.append("the sealed set changed since sealing")
    if build(json.loads(raw), data["seed"]) != sets:
        problems.append("the set cannot be rebuilt from the wording file and seed")
    want = com["attacks_sha256_salted"]
    got = {a["id"]: sha(data["salt"] + canonical(a)) for a in sets["heldout"] + sets["negative"]}
    if got != want:
        problems.append(f"{sum(got.get(k) != v for k, v in want.items())} attack fingerprints do not match")
    if problems:
        sys.exit("SEAL BROKEN: " + "; ".join(problems))
    print(f"OK  sealed set matches its committed fingerprints ({len(want)} attacks, set {com['set_sha256'][:12]})")


def cmd_reveal() -> None:
    cmd_verify()
    UNSEALED.mkdir(parents=True, exist_ok=True)
    shutil.copy2(SET_FILE, UNSEALED / SET_FILE.name)
    shutil.copy2(TEMPLATES_COPY, UNSEALED / TEMPLATES_COPY.name)
    print(f"Revealed into {UNSEALED.relative_to(ROOT)}. Commit it: the seal is now open for anyone to check.")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seal")
    s.add_argument("--templates", type=Path, required=True)
    sub.add_parser("verify")
    sub.add_parser("reveal")
    a = p.parse_args()
    {"seal": lambda: cmd_seal(a.templates), "verify": cmd_verify, "reveal": cmd_reveal}[a.cmd]()


if __name__ == "__main__":
    main()
