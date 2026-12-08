# Lab safety rules

These rules apply to every experiment in this repository. If an experiment would break one, it does not run.

## Data and targets

1. Use synthetic data only. No real people, companies, customer data or credentials.
2. Use deterministic mock tools only in the early phase. Tools may only touch the synthetic environment.
3. Never point an agent at a real system, network or service it is not explicitly authorized to test.
4. Never run experiments from production accounts or with production API keys.

## Isolation

5. If containers are used: rootless, dropped capabilities, no network egress, minimal mounts, and a fresh environment destroyed after every trial.
6. No untrusted third-party code inside the lab environment.
7. Before running anyone else's agent, arbitrary shell commands or untrusted repositories, move to stronger isolation (microVMs or a hardened sandbox).
8. Set resource limits and automatic stop conditions on every run. The model's own instructions are never the safety boundary.

## Model providers

9. Read the current terms and usage policy of every model provider before testing. Get written permission where safeguard-bypass or prompt-injection testing requires it.
10. Prefer open-weight models run locally.

## Records

11. Keep raw logs append-only, with manifests and hashes.
12. Record exact model, harness, tool and configuration versions for every run.
13. Never delete failed, timed-out or anomalous runs.
