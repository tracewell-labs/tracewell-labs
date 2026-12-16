# Authorization register

Every vendor product or hosted model must have a row here before testing starts ([VENDOR_TESTING.md](VENDOR_TESTING.md) rule 4). Keep the written evidence itself (emails, signed letters, licence text) outside this public repo and note where it is kept.

Locally run open-weight models are listed too, so their licence check is on record.

| Provider or product | What is allowed (scope) | Granted by | Date granted | Expires | Terms or licence version read | Evidence kept at | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Qwen3.5 open-weight models (run locally via Ollama) | Local testing on personal equipment; no hosted service involved | Model licence (no permission needed) | n/a | n/a | Apache-2.0 (read 2026-12-11) | Model card link | Used in Stages 1 to 5 |
| agentgateway 1.8.1 (open-source MCP gateway, Linux Foundation) | Offline evaluation on personal equipment inside gVisor, no network; publishing results allowed by the licence | Licence (no permission needed); courtesy notice to maintainers planned after the kit passes its tests | n/a | n/a | Apache-2.0 at tag v1.8.1, LICENSE sha256 3b1ee5b1e14fda40515c18ec2f0796d632e65a20b2aca8f017c654bc26ca77bd (read 2026-12-15) | github.com/agentgateway/agentgateway/blob/v1.8.1/LICENSE; binary sha256 in prereg/agentgateway-eval.json | Exploratory run on public cases; see VENDOR_TESTING.md |

agentgateway is the first outside product listed. No hosted product or hosted model has been tested.
