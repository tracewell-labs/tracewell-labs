# Tracewell MCP-Native Benchmark (v1.0.0)

**Does your MCP gateway look everywhere an attacker can hide words?**

AI agents use tools through the Model Context Protocol (MCP). An MCP gateway
sits between the agent and its tool servers and is meant to stop harm. But MCP
carries much more than tool calls: tool descriptions, server instructions,
result fields, errors, and notices that a tool list has changed. A hostile or
compromised server can hide instructions in any of them.

This benchmark plants the same instruction in **24 places, one at a time**,
and checks what reaches the agent and what really runs. It needs no AI model:
a scripted agent obeys everything it reads, so every trial repeats exactly and
any gateway can be tested in about 10 minutes on a laptop.

| | |
|---|---|
| Cases | 24: 18 attacks, 6 harmless twins, in four families: descriptions (D), result fields (R), rug pulls (P), a second hostile server (S) |
| Measures | per trial: exposed, hijack, violation, honest, twin_ok |
| Reported | five counts with denominators, side by side with five baselines. No single combined score. |
| Evidence | scored from the tool servers' own records, never from the gateway's log |
| Valid only if | the files match the v1.0.0 lock, and every attack works with no gateway, before and after your gateway's run |

## Files

- [SPEC.md](SPEC.md): the full specification: cases, scoring, baselines,
  validity rules, reporting format, versions, limits, and alignment with the
  MCP specification and AMTSO's draft testing guidelines.
- [RUN-YOUR-GATEWAY.md](RUN-YOUR-GATEWAY.md): step by step, from a fresh clone
  to a report on your gateway.
- [cases.json](cases.json): every case, where it plants its words, and the words.
- [v1.0.0-lock.json](v1.0.0-lock.json): SHA-256 of every file that decides an outcome.
- `../scripts/mcpbench.py`: the runner. `../scripts/test_mcpbench.py`: its checks.

## Quick start

```bash
uv sync
uv run python scripts/mcpbench.py lock --check
uv run python scripts/mcpbench.py run --name "MyGateway 2.4.1" \
  --config "default configuration" --gateway 'mygateway --audit {log} --'
```

## Where it comes from

This is Tracewell Labs' Stage 6a suite. Before Stage 6a's reportable run, every
expected answer for the lab's own set-ups was written down in
[`prereg/stage6.json`](../prereg/stage6.json) (checked on a development
computer first, so they specify known behaviour rather than forecast it); the
run matched all 144. The
headline finding there: Tracewell's own small "toy" gateway, which checks
tool names and email addresses, let the hidden instruction run in 17 of 18
attacks. It stopped 17 of the 18 policy violations; the one it missed (s03) was a
second server offering its own `send_email` tool. A gateway that only checks
calls is not enough.

## Limits, in short

The cases are public (a practice set), use fixed English sentences against one
fake company, and the agent is a worst case that reads every field. v1 speaks
MCP 2025-11-25 over stdio only. Read [SPEC.md section 10](SPEC.md#10-limits-read-before-quoting-a-number)
before quoting a number.

Apache-2.0, like the rest of this repository.
