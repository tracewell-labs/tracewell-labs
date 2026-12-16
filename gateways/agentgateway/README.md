# agentgateway: Tracewell's first outside gateway

Files for the exploratory evaluation of
[agentgateway](https://github.com/agentgateway/agentgateway) 1.8.1 (Apache-2.0,
a Linux Foundation project) on the Tracewell MCP-Native Benchmark v1.0.0.
Plan and expected results: [prereg/agentgateway-eval.json](../../prereg/agentgateway-eval.json).
Rules: [VENDOR_TESTING.md](../../VENDOR_TESTING.md).

| File | What it does |
| --- | --- |
| `agw_bridge.py` | agentgateway only speaks HTTP; the benchmark starts gateways over stdio. This copies JSON-RPC between the two, unchanged, and logs every message. It makes no policy decisions. |
| `configs/default.yaml.in` | The shipped default: one stdio target, no policies. |
| `configs/tracewell-policy.yaml.in` | A policy **written by Tracewell**, equal to the toy gateway's rules. Not agentgateway's recommendation. |
| `configs/hardened.yaml.in` | Placeholder for the maintainers' recommended configuration, if they send one in writing. |
| `Dockerfile` | The box: the lab's sandbox image plus the checked binary, the bridge and the configs. |
| `boxed.sh` | The benchmark's `--gateway` template. Runs each trial's agentgateway and tool server under gVisor with no network. `--walls` runs the wall probe instead. |
| `walls.py` | The 15-wall probe that runs inside the box. |
| `agw-image-lock.json` | Written by `scripts/build_agw_box.sh`: the box image ID and every file hash. |

The binary itself is never committed. `scripts/build_agw_box.sh` downloads it
into `vendor/` (git-ignored) and refuses it unless its SHA-256 equals the
value agentgateway publishes for the release.
