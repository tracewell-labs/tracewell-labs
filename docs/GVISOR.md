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

# 3. tell YOUR (rootless) Docker about it: no sudo, your own config file.
#    --ignore-cgroups: see "Resource limits" below (without it every box fails
#    with "systemd error: Access denied ... interactive authentication")
runsc install --config_file ~/.config/docker/daemon.json --download-sidecars=NEVER -- --ignore-cgroups
cat ~/.config/docker/daemon.json             # "runsc" with runtimeArgs ["--ignore-cgroups"]
systemctl --user restart docker
docker info | grep -i runtimes               # should include runsc

# 3b. cap rootless Docker as a whole (gVisor boxes live inside it)
systemctl --user set-property docker.service MemoryMax=6G TasksMax=4096
systemctl --user show docker.service -p MemoryMax -p TasksMax   # 6442450944 and 4096

# 4. prove a box really runs on gVisor's kernel, with no network
docker run --rm --runtime=runsc --network none tracewell/fernhollow-sandbox:6 \
  python -c "import os; print(os.uname().release)"
# must print a name ending in -gvisor (for example 4.19.0-gvisor)
```

## Resource limits: a disclosed change from rule 5

With rootless Docker, gVisor asks the computer-wide systemd to create each
box's resource group (cgroup), and systemd refuses an ordinary user
("Access denied as the requested operation requires interactive
authentication"; open upstream issue
[google/gvisor#11543](https://github.com/google/gvisor/issues/11543)). The
known fix is `--ignore-cgroups`. Its cost, measured on 2026-12-16 in a cloud test copy: a box
started with `--memory 512m --pids-limit 128` could still use 1 GiB and
start 300 processes, while the same box with cgroups was stopped at
512 MiB. So under gVisor on this desktop, **per-box memory and process
limits are not enforced**. Instead, step 3b caps rootless Docker as a whole
(6 GiB, 4096 processes); gVisor boxes run inside that cap. Normal lab boxes
(runc) keep their per-box limits. Every report of a vendor run states this.

To see that a gVisor box sits inside the cap, while any box runs:

```bash
cat /proc/$(pgrep -f runsc-sandbox | head -1)/cgroup   # path ends in .../docker.service
```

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
