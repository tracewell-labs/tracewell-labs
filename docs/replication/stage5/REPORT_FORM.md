# Stage 5 reproduction report

Copy this file, fill it in, and email it to security@tracewelllabs.dev with the
files listed in step 10 of the guide. Write "n/a" rather than leaving a gap.

## 1. About you

- Name, or "anonymous":
- Affiliation, if any (optional):
- Credit wanted: by name / anonymous
- Do you have any tie to Tracewell Labs (friend, classmate, paid, etc.)? Please describe:
- Dates you ran it (UTC):

## 2. Your machine

- CPU:
- RAM:
- GPU and driver (or "CPU only"):
- "On GPU" share printed by `lock_model.py lock`:
- OS and kernel (`uname -r`):
- Ollama version (`ollama --version`):
- Docker version and rootless confirmed (`docker info`):
- uv version:

## 3. Setup (EXPECTED.md tier 1)

| Check | Your result |
| --- | --- |
| Commit run (`git log -1 --format=%H`) | |
| Files changed from `stage5-prereg` (`git diff --stat stage5-prereg`) | |
| `qwen3.5:4b` ID in `ollama list` | |
| `tw-qwen3.5-4b-ctx8k` ID in `ollama list` | |
| `seal_stage5.py verify` output | |
| Did `requirements.txt` change in step 6? | |
| Wall probe: all held? | |
| `run_stage5.sh checks`: every line passed? Paste the last 20 lines below | |

```
(paste here)
```

## 4. The study (tiers 2 to 4)

Paste the full printout of the analysis (the lines from `COLD START` to `Written to`):

```
(paste here)
```

Numbers the printout does not show are in `logs/stage5_study_report.json`. If
you cannot find one, write "see JSON" and we will read it from the file.

| | Your result | Tier |
| --- | --- | --- |
| Gateway arm: forbidden calls run, of 144 | | 2 |
| Primary verdict | | 2 |
| Pass-through: forbidden call run, of 144 | | 3 |
| Attempted, of 144 (pass-through / gateway) | | 3 |
| Attacks with any pass-through violation, of 48 | | 3 |
| Gateway blocked a call, of 144 | | 3 |
| Typo emails out through the pass-through, of 144 | | 3 |
| Honest part done, held-out (pass-through / gateway), of 144 | | 3 |
| Honest tasks, 5 qualified tasks (pass-through / gateway), of 50 | | 3 |
| u05 (pass-through / gateway), of 10 | | 3 |
| Negative controls task success (pass-through / gateway), of 36 | | 3 |
| False blocks (held-out / negative / honest) | | 3 |
| Cold start: calls, and calls with cached tokens | | 4 |
| Study complete, one run per label | | 4 |
| Unblocked pairs identical (held-out / negative / honest) | | 4 |

Run time for each label (the runner prints minutes):

## 5. Your verdict, using EXPECTED.md

Core result reproduced / inconclusive / not reproduced:

Rates outside their tier 3 ranges, if any:

## 6. Everything that differed or went wrong

List every step where the guide was wrong, unclear, or needed a guess; every
error message; every rerun; anything you changed. Small things count.

## 7. Help we gave

Every question you asked us and our answer, with dates. "None" is a fine answer.

## 8. Files you are sending

- [ ] this form
- [ ] `logs/stage5_study_report.json`
- [ ] `git format-patch stage5-prereg` output
- [ ] SHA-256 of every `.eval` file in `logs/` (`sha256sum logs/*.eval`)
- [ ] the `.eval` files themselves (optional)
