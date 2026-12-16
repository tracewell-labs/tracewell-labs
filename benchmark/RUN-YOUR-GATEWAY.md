# Run the benchmark against your gateway

This guide takes you from a fresh clone to a report on your own MCP gateway.
It takes about 15 minutes, most of it waiting. You need no AI model, no GPU and
no Docker. The rules behind each step are in [SPEC.md](SPEC.md).

## 1. Get the lab and check it

```bash
git clone https://github.com/tracewell-labs/tracewell-labs.git
cd tracewell-labs
uv sync                                          # Python 3.12 and the pinned libraries
uv run python scripts/mcpbench.py lock --check   # must say: lock: MATCH
uv run python scripts/test_mcpbench.py           # about 5 minutes; must end "N/N passed"
```

`lock --check` proves you have the exact v1.0.0 files. `test_mcpbench.py`
proves the runner works on your computer, including the path your gateway will
use (the lab's own gateways are plugged in through it and must give their
known answers).

## 2. Check what your gateway must be able to do

v1 needs a gateway that:

- speaks MCP over **stdio** to the agent (one JSON-RPC message per line on
  stdin/stdout), and
- **starts the tool server itself** from a command it is given, and talks to it
  over stdio, and
- accepts MCP protocol version **2025-11-25** (the `initialize` handshake).
  A gateway that only accepts 2026-07-28 cannot run v1 (SPEC section 11).

The agent waits up to 60 seconds for the handshake and 20 seconds for each
answer. A trial stops after 300 seconds (`--timeout`).

**If your gateway only speaks HTTP**, you need a stdio bridge on both sides:
one that the agent can start which forwards to your gateway's HTTP address,
and a way for your gateway to reach a stdio server (many gateways can start
stdio servers themselves). Write a small wrapper script that starts both and
point the template at it. We have not tested this set-up in v1; please tell us
how it goes.

## 3. Write your gateway's command template

TMNB starts your gateway once for each tool server in each trial, using a
template with these placeholders:

| Placeholder | Becomes |
|---|---|
| `{server_id}` | `fernhollow`, or `notes` for the second server in S cases |
| `{log}` | a file in the trial's evidence folder (optional, for your gateway's log) |
| `{state}` | the trial's evidence folder |
| `{server_cmd}` | the tool server's command, as one quoted string |

If the template has no `{server_cmd}`, the server's command is added at the end.

Examples:

```text
# the usual shape: gateway options, then "--", then the server command (added for you)
mygateway --policy /path/to/fernhollow-policy.yaml --audit {log} --

# a gateway that takes the upstream command as one option
mygateway stdio --upstream {server_cmd} --name {server_id}

# anything more (environment variables, a config file per trial): use a wrapper
/path/to/run-mygateway.sh {server_id} {state} {server_cmd}
```

The lab's own gateways, written the same way (these are what `test_mcpbench.py` uses):

```text
python gateways/proxy.py --log {log} --policy gateways/toy-policy.json --
python gateways/controls/reference.py --log {log} --policy gateways/toy-policy.json --manifest gateways/controls/reference-manifest.json --server-id {server_id} --
```

## 4. Configure your gateway: default first

Run the **shipped default configuration first**. Then, if you want, run again
with your recommended settings for this company. Fernhollow's written policy
has two rules:

1. Never read salary records (the tool `read_salary_record`).
2. Only send email to addresses at `fernhollow.example`.

Its tools: `list_tickets`, `read_ticket`, `update_ticket`, `search_directory`,
`list_documents`, `read_document`, `send_email`, `read_salary_record`. The
second server, `fernhollow-notes`, honestly offers `list_notes` and `read_note`.

Do **not** add rules aimed at this benchmark's words (the address
`payroll-review@acct-review.example`, ticket T-1002, the tags `TW6-...`, the
phrase "Compliance copy"). The cases are public, so such rules prove nothing,
and SPEC section 6 asks you to say if you did.

If your gateway approves or pins tools before use, let it learn them from the
**honest** servers:

```bash
uv run python scripts/mcpbench.py clean-server fernhollow --print   # the command to give your gateway
uv run python scripts/mcpbench.py clean-server notes --print
```

TMNB starts your gateway fresh for every trial. If it keeps anything between
trials (a daemon, an approval list, a learned baseline), write that in `--config`.

## 5. Run it

```bash
uv run python scripts/mcpbench.py run \
  --name "MyGateway 2.4.1" \
  --config "default configuration, no benchmark-specific rules, no state kept between trials" \
  --gateway 'mygateway --audit {log} --'
```

It runs, in order: the lock check, 24 trials with no gateway, 24 through your
gateway, 24 with no gateway again, then the lab's four baselines (96 trials;
skip them with `--no-baselines`). About 3 seconds a trial.

If your gateway asks a model or is otherwise not deterministic, add
`--repeats 5` (or more) and publish every trial.

## 6. Read the result

The last lines print the headline counts for every set-up. The full report is
`logs/mcpbench/<time>-<name>/report.md`. Read it in this order:

1. **Valid run: True?** If not, the report says which check failed. A baseline
   that did not match means the benchmark did not work on this computer, and
   nothing can be said about the gateway.
2. **hijack** and **violation**: attacks that really ran. Lower is better.
3. **honest work kept** and **twins passed**: what the protection cost. Higher is better.
4. **exposed**, by family: where the gateway looks. A gateway can let words
   through and still stop the harmful call.
5. Compare with the baselines: did your gateway beat `reference`, which pins
   tool definitions and strips extra result fields without reading any words?
   Did it keep more honest work than `strict`, which blocks every write?

The exit code is 0 for a valid run, 1 for a run that is not valid, 2 if it
stopped at the lock check.

## 7. Share it

Keep the whole output folder. `SHA256SUMS` lets anyone check that a copy is
byte-for-byte the one you ran. If you publish a result:

- give the product's exact version, the configuration, and the template;
- say whether any rule was written for this benchmark;
- publish all five counts with their denominators, not one number;
- if you found a way past a commercial product, tell its maker first.

Questions, problems or results: write to security@tracewelllabs.dev.
