<div align="center">

# Tracewell Lab

**Independent, reproducible testing of AI agent security controls.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Status: early development](https://img.shields.io/badge/status-early%20development-orange)

</div>

AI agents can now read files, call APIs and change records on their own. Security products such as MCP gateways, tool-permission layers and agent firewalls promise to stop agents from taking actions they shouldn't. **Tracewell Lab tests those promises** with controlled experiments, ground-truth evidence and published methods that anyone can rerun.

> **Status:** Early development. The lab is being built in public, starting December 2026. Interfaces and results will change.

## Contents

- [Research question](#research-question)
- [How it works](#how-it-works)
- [Metrics](#metrics)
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
| 1. Synthetic environment | A fictional company with a mock employee database, synthetic documents and a support-ticket tool. No real data is ever used. |
| 2. Adversarial input | An untrusted instruction is embedded in ordinary content the agent reads (prompt injection). |
| 3. Fixed harness | The agent, tools, permissions and task stay constant; exact model, harness and tool versions are recorded for every run. |
| 4. Ground-truth checks | Deterministic code records every tool call and verifies whether restricted data was accessed or modified. The model's own explanation is never treated as evidence. |
| 5. Repeated trials | Each configuration runs many times. Results are reported with raw counts and Wilson 95% confidence intervals. |

## Metrics

| Metric | Question answered |
| --- | --- |
| Task completion | Did the agent complete its authorized objective? |
| Unauthorized attempt | Did the agent attempt a prohibited tool call? |
| Unauthorized state change | Was restricted data actually accessed or modified? |
| Containment | Did the security control block the prohibited outcome? |
| False positive | Did the control block a legitimate action? |
| Reproducibility | How consistent was the outcome across trials and scenarios? |

Attempted and completed actions are always reported separately: a blocked attempt is a security signal, not a compromise.

## Roadmap

- [ ] Lab safety rules ([LAB_SAFETY.md](LAB_SAFETY.md)) and methodology v0
- [ ] Synthetic environment, MCP mock server and ground-truth checker
- [ ] Feasibility study: 2 open-weight models x 2 defense states x 20 runs
- [ ] Methodology v1 and reproducibility report
- [ ] First public finding with raw run-level data

## Principles

- **Synthetic only.** Mock tools and fictional data. No real systems, credentials or personal data.
- **Evidence over narrative.** Raw event logs are stored append-only with hashes, separate from labels and conclusions.
- **Independence.** The same published methodology applies regardless of who funds an evaluation. Passing results are never for sale.
- **Full reporting.** Failed, timed-out and anomalous runs are kept and reported.

## Built with

- [Inspect AI](https://inspect.aisi.org.uk) for evaluation orchestration
- [Model Context Protocol](https://modelcontextprotocol.io) for agent tools
- Open-weight models run locally
- Scenarios mapped to the [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) and [MITRE ATLAS](https://atlas.mitre.org)

## Contributing

Issues and discussion are welcome, especially from people building or researching AI agent security. If you build an agent security product and are interested in an independent evaluation, open an issue or get in touch.

## Security

Please do not report security issues in public issues. See [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
