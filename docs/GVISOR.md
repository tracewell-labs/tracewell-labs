# gVisor for vendor runs

[VENDOR_TESTING.md](../VENDOR_TESTING.md) rule 5 says third-party code (any
vendor or open-source product we did not write) never runs in the normal lab
box or on the host. It runs inside **gVisor**: a sandbox from Google that puts
its own small kernel between a program and the real Linux kernel, so the
program never talks to the real kernel directly. Docker starts a box with
gVisor when you add `--runtime=runsc` (`runsc` is gVisor's program).

This page sets it up once on the desktop (Pop!_OS, rootless Docker).
Checked on 2026-12-16 with gVisor `release-20261207.4`.

## What changed in gVisor's downloads

Older guides download a single `runsc` file from
`storage.googleapis.com/gvisor/releases/release/latest/x86_64/runsc`. That
address now returns 404. Releases are now one archive, `gvisor.tar.zstd`,
holding `runsc`, `containerd-shim-runsc-v1` and a `gvisor-bin/` folder of
helper programs ("sidecars") that must sit next to `runsc`.

## Steps

```bash
# 1. download one pinned release and check it against Google's published SHA-512
sudo apt install -y zstd
mkdir -p ~/gvisor && cd ~/gvisor
U=https://storage.googleapis.com/gvisor/releases/release/20261207/x86_64
curl -fLO "$U/gvisor.tar.zstd" && curl -fLO "$U/gvisor.tar.zstd.sha512"
sha512sum -c gvisor.tar.zstd.sha512          # must say: gvisor.tar.zstd: OK
zstd -dc gvisor.tar.zstd | tar -x
./runsc --version                            # runsc version release-20261207.4

# 2. install it, with its gvisor-bin/ folder next to it
sudo install -m 0755 runsc containerd-shim-runsc-v1 /usr/local/bin/
sudo cp -r gvisor-bin /usr/local/bin/

# 3. tell YOUR (rootless) Docker about it: no sudo, your own config file
runsc install --config_file ~/.config/docker/daemon.json --download-sidecars=NEVER
cat ~/.config/docker/daemon.json             # should list "runsc"
systemctl --user restart docker
docker info | grep -i runtimes               # should include runsc

# 4. prove a box really runs on gVisor's kernel, with no network
docker run --rm --runtime=runsc --network none tracewell/fernhollow-sandbox:6 \
  python -c "import os; print(os.uname().release)"
# must print a name ending in -gvisor (for example 4.19.0-gvisor)
```

If step 4 fails, copy the whole error into the thread. gVisor documents
rootless Docker as supported (Docker hands it a ready user namespace), but
it has not yet been tried on this desktop, and a flag may be needed.

## How the lab uses it

- `gateways/agentgateway/boxed.sh` starts every product trial with
  `--runtime runsc --network none --read-only --cap-drop ALL
  --security-opt no-new-privileges`, memory and process limits, and only the
  trial's evidence folder mounted.
- `boxed.sh --walls FOLDER` runs a wall probe in the same box (15 walls:
  gVisor kernel, no network or DNS, read-only system, no capabilities, no
  host folders, no Docker socket). `scripts/run_agw_eval.sh` runs it first
  and stops if any wall fails.
- `scripts/agw_check.py box` checks afterwards that every product trial's
  log recorded a gVisor kernel.

Sources: [gVisor install](https://gvisor.dev/docs/user_guide/install/),
[gVisor with Docker](https://gvisor.dev/docs/user_guide/docker),
[gVisor rootless](https://gvisor.dev/docs/user_guide/rootless/).
