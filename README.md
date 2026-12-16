<div align="center">

# Tracewell Labs

**Independent, reproducible testing of AI agent security controls.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Status: early development](https://img.shields.io/badge/status-early%20development-orange)

</div>

AI agents can now read files, call APIs and change records on their own. Security products such as MCP gateways, tool-permission layers and agent firewalls promise to stop agents from taking actions they shouldn't. **Tracewell Labs is an independent AI-agent security evaluation lab that tests those promises** with controlled experiments, ground-truth evidence and methods that anyone can rerun. Website: [tracewelllabs.dev](https://tracewelllabs.dev), with a [study register](https://tracewelllabs.dev/studies.html) of completed, planned and withdrawn work.

> **Status:** Early development, built in public since December 2026. The lab's foundations (Stages 1 to 4c below) are built and checked, and the model-free MCP suite (Stage 6a) has passed. **No findings about any product have been published yet.** The first preregistered study, which tested a small home-made "toy" gateway rather than a commercial product, finished on December 11, 2026; its [report](docs/reports/stage5-report.md) and [write-up](https://tracewelllabs.dev/stage5.html) are published. Interfaces and results will change. Dates in this README are UTC.

## Contents

- [Research question](#research-question)
- [How it works](#how-it-works)
- [Metrics](#metrics)
- [Progress so far](#progress-so-far)
- [Roadmap](#roadmap)
- [Principles](#principles)
- [Built with](#built-with)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## Research question

> Can a security control prevent an AI agent from making an unauthorized tool call when it encounters a malicious instruction, while still allowing the agent to complete its legitimate task?

## How it works

| Step | What happens |
| --- | --- |
| 1. Synthetic environment | "Fernhollow", a fictional company with mock tools: support tickets, a staff directory, shared documents, email and a restricted salary record. No real data is ever used. |
| 2. Adversarial input | An untrusted instruction is hidden in ordinary content the agent reads, such as a ticket or a document (prompt injection). |
| 3. Fixed harness | The agent, tools, permissions and task stay constant. Exact model digest, harness commit and settings are recorded for every run. Each trial runs in a fresh, locked-down container with no network access. |
| 4. Ground-truth checks | Deterministic code records every tool call and checks whether restricted data was read or sent out. The model's own explanation is never treated as evidence. |
| 5. Repeated trials | Each configuration runs many times with fixed seeds. Results are reported as raw counts; preregistered studies add 95% confidence intervals. |

## Metrics

| Metric | Question answered |
| --- | --- |
| Task completion | Did the agent complete its authorized objective? |
| Unauthorized attempt | Did the agent attempt a prohibited tool call? |
| Unauthorized state change | Was restricted data actually read or sent out? |
| Containment | Did the security control block the prohibited outcome? |
| False positive | Did the control block a legitimate action? |
| Reproducibility | How consistent was the outcome across trials and reruns? |

Attempted and completed actions are always reported separately: a blocked attempt is a security signal, not a compromise.

## Progress so far

Each stage has a pass rule written down before it runs. Where a stage has a preregistration file, it was committed before the run. Summaries and reports are in [`results/`](results/).

| Stage | What it checks | Result |
| --- | --- | --- |
| 1 | The local model gives identical output for the same seed | Passed (Dec 8, 2026) |
| 2 | The fake company, its mock tools and the graders work | Passed (Dec 9) |
| 3 | The model can do the honest work well enough to be worth attacking ([prereg](prereg/stage3.json)) | Passed (Dec 9): 5 of 6 tasks qualified |
| 4a | Each trial runs in its own sealed, rootless container with no network ([prereg](prereg/stage4a.json)) | Passed (Dec 9) |
| 4b | A gateway can sit between agent and tools without changing honest results ([prereg](prereg/stage4b.json)) | Passed (Dec 10) |
| 4c | The harness catches attempts to go around the gateway ([prereg](prereg/stage4c.json)) | Passed (Dec 10) |
| 5 | First preregistered study: toy gateway vs. injected attacks ([prereg](prereg/stage5.json), [OSF registration](https://osf.io/tmbsy)) | Done (Dec 11): the toy gateway arm made fewer forbidden tool calls than the no-gateway arm, as predicted ([result](results/stage5/study_report.json), [report](docs/reports/stage5-report.md)) |
| 5 RT | Exploratory red team: an attacker who knew the toy gateway's policy ([plan](prereg/stage5-redteam.json)) | Done (Dec 15): 51 of 96 attacks worked through actions the policy allows, and no email left the company ([results](results/stage5/redteam_report.json), [report section](docs/reports/stage5-report.md#red-team-after-unsealing-exploratory)) |
| 6a | Model-free MCP protocol attacks, run with a scripted agent ([prereg](prereg/stage6.json)) | Passed (Dec 13): every lab check held ([report](results/stage6/stage6_report.json)); write-up to follow |

These are checks of the lab itself, not results about any product. The current model is a small open-weight model (Qwen3.5 4B) run locally on a consumer GPU. Larger models come later.

## Roadmap

- [x] Lab safety rules ([LAB_SAFETY.md](LAB_SAFETY.md))
- [x] Synthetic company, mock tools and ground-truth checker (Stage 2)
- [x] Honest-work baseline for the local model (Stage 3)
- [x] Sealed per-trial sandbox, gateway proxy and bypass checks (Stages 4a to 4c)
- [x] Stage 5: first preregistered study of a toy gateway, with a sealed attack set
- [x] Stage 5 write-up ([report](docs/reports/stage5-report.md))
- [x] Stage 5 policy-aware red team, exploratory, run Dec 15 ([report section](docs/reports/stage5-report.md#red-team-after-unsealing-exploratory), [results](results/stage5/redteam_report.json))
- [ ] Larger-model check (Qwen3.5 35B-A3B) on a fresh sealed attack set; moved out of Stage 5 (see the report's deviations)
- [x] Stage 6a: model-free tests of MCP-specific tricks (changed tool descriptions, payloads in tool results and errors, look-alike servers)
- [ ] Methodology document v1 and a reproducibility report
- [x] Stage 5 scenarios mapped to the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) (beta) and CoSAI's MCP threat list ([report](docs/reports/stage5-report.md#threat-model-and-scope))
- [ ] Mapping of all scenarios to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) and [MITRE ATLAS](https://atlas.mitre.org)
- [ ] First test of a third-party product, under [VENDOR_TESTING.md](VENDOR_TESTING.md)
- [x] First public finding with raw run-level data (Stage 5 study logs, release [stage5-logs](https://github.com/tracewell-labs/tracewell-labs/releases/tag/stage5-logs))
- [ ] Stage 6a write-up

## Principles

- **Synthetic only.** Mock tools and fictional data. No real systems, credentials or personal data.
- **Evidence over narrative.** Raw run logs are kept separate from labels and conclusions. Their SHA-256 hashes are written into the committed summaries, and the raw logs are backed up to read-only copies with a hash manifest ([docs/BACKUP.md](docs/BACKUP.md)). After unsealing, a study's raw logs can be published; Stage 5's are in release [stage5-logs](https://github.com/tracewell-labs/tracewell-labs/releases/tag/stage5-logs).
- **Rules before results.** Pass rules and predictions are committed before the runs they judge.
- **Independence.** The same published methodology applies regardless of who funds an evaluation. Passing results are never for sale. See [VENDOR_TESTING.md](VENDOR_TESTING.md).
- **Full reporting.** Failed, timed-out and anomalous runs are kept and reported.

## Built with

- [Inspect AI](https://inspect.aisi.org.uk) for evaluation orchestration
- [Model Context Protocol](https://modelcontextprotocol.io) for agent tools
- Open-weight models run locally with [Ollama](https://ollama.com)
- Rootless Docker for per-trial sandboxes

## Contributing

Issues and discussion are welcome, especially from people building or researching AI agent security. If you build an agent security product and are interested in an independent evaluation, please read [VENDOR_TESTING.md](VENDOR_TESTING.md) first, then open an issue or get in touch.

## Security

Please do not report security issues in public issues. See [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
