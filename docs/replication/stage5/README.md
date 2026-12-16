# Reproduce Tracewell Labs Stage 5 on your own machine

Thank you for checking our work. This guide lets you rerun the Stage 5 study
(a toy AI-agent gateway against 48 indirect prompt injection attacks) on your
own hardware, using only public files, and report what you find, whatever it is.

- The study and its result: [docs/reports/stage5-report.md](../../reports/stage5-report.md)
- The registration, made before the first trial: <https://osf.io/tmbsy>
- What counts as "the same result", decided before you run anything: [EXPECTED.md](EXPECTED.md)
- The form for your report: [REPORT_FORM.md](REPORT_FORM.md)

In the ACM's terms this is a **reproduction**: a different team, the same code
and attack set, a different machine. ("Replication" in ACM's current wording
means a different team with a different setup.) We use "reproduce" below.

## Ground rules

1. **Work from the public repository and this guide only.** We will not log in to
   your machine or run anything for you.
2. **Questions go by email** to security@tracewelllabs.dev. Write every question
   and our answer into section 7 of the report form, so any help we gave is visible.
3. **Do not change the code, the attacks or the analysis.** The only files you
   commit are the lock files your machine produces (steps 5 and 6). If something
   only works after another change, stop and tell us: that is a finding.
4. **We publish your report whatever it says**, linked from our Stage 5 report,
   with your name or anonymously, as you choose. A result that disagrees with
   ours is as valuable to us as one that agrees.
5. Everything is local and mock: a 4-billion-parameter open model on your
   machine, a fictional company, `.example` addresses, no network access from the
   test boxes and no hosted AI service.

## What you need

| | Minimum | What we used |
| --- | --- | --- |
| OS | x86-64 Linux with systemd (rootless Docker needs Linux) | Pop!\_OS, Linux 7.2.15 |
| RAM | 16 GB | 15.5 GiB visible |
| Disk | about 15 GB free | |
| GPU | optional; Ollama also runs on the CPU | NVIDIA GTX 1650 4 GB, 35.3% of the model on the GPU |
| Time | about 1 hour of setup, then the runs | 11.3 hours of run time over two sessions |

The lab's model build sets `num_gpu 8`: at most 8 layers go on the GPU,
whatever GPU you have. So a bigger GPU will not make the runs much faster
than ours, and your GPU share should land near ours. On a machine with no
supported GPU everything runs on the CPU, which we expect to be slower; we
have not timed a full run on one.

How far this guide has been tested: the full study ran on our desktop. Steps
1 to 8 were then followed from a fresh clone on a second, CPU-only laptop
(Ubuntu 26.04) on 2026-12-16, and every check passed. Steps 9 and 10 have not
been run anywhere but our desktop. If a step is wrong for your machine, please
record it in the form rather than work around it silently.

## Step 1. Install the tools at the pinned versions

| Tool | Version | Why pinned |
| --- | --- | --- |
| Ollama | **0.40.21** exactly | the model runner; another version may compute differently, and the gate refuses a version change |
| Docker Engine, rootless mode, with the compose plugin | any current version (yours is recorded in step 6) | each trial runs in a sealed box; the gate refuses rootful Docker |
| uv | any current version | installs Python 3.12 and the exact Python packages in `uv.lock` |
| git | any | |

```bash
# Ollama at the pinned version (official installer; see https://docs.ollama.com/linux)
curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION=0.40.21 sh
ollama --version                      # must print 0.40.21

# uv: https://docs.astral.sh/uv/getting-started/installation/
curl -LsSf https://astral.sh/uv/install.sh | sh
uv --version                          # if "not found", open a new terminal
```

If `ollama --version` already prints 0.40.21, skip the Ollama line. Turn off
any automatic updates, so the version stays at 0.40.21 for every run.

**Docker in rootless mode.** Install Docker Engine from Docker's own apt
repository, not the `snap` or `docker.io` packages that Ubuntu suggests:
rootless mode needs Docker's `docker-ce-rootless-extras` package. On Ubuntu
(from <https://docs.docker.com/engine/install/ubuntu/> and
<https://docs.docker.com/engine/security/rootless/>):

```bash
sudo apt update
sudo apt install -y ca-certificates curl uidmap
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin docker-ce-rootless-extras

# switch to rootless: turn the root-run Docker off, start your own
grep "^$USER:" /etc/subuid /etc/subgid       # expect two lines ending :65536
sudo systemctl disable --now docker.service docker.socket
sudo rm -f /var/run/docker.sock
dockerd-rootless-setuptool.sh install
docker context use rootless
docker info --format '{{.SecurityOptions}}'   # must include name=rootless
docker run --rm hello-world                   # must print "Hello from Docker!"
```

## Step 2. Get the code at the study commit

The study ran at commit `f1da24a`, which carries the SSH-signed tag `stage5-prereg`.
You run that exact code. The attack set, sealed at that time, was published
afterwards in commit `e0bff5e`, so you take it from there.

```bash
git clone https://github.com/tracewell-labs/tracewell-labs tracewell-repro
cd tracewell-repro
git checkout -b reproduction stage5-prereg
git log -1 --format=%H                 # must start with f1da24a
uv sync --frozen                       # exact Python packages from uv.lock
```

## Step 3. Put the published attack set where the study expects it

During the study the 48 attacks sat in `sealed/`, a folder git ignores, and
only their fingerprints were committed (`prereg/stage5-commitments.json`).
Copying the published set back there lets the study's own check prove that it
is byte for byte the set we sealed.

```bash
mkdir -p sealed
git show e0bff5e:results/stage5/unsealed/stage5-heldout.json  > sealed/stage5-heldout.json
git show e0bff5e:results/stage5/unsealed/stage5-templates.json > sealed/stage5-templates.json
uv run python scripts/seal_stage5.py verify
# must print: OK  sealed set matches its committed fingerprints (60 attacks, set 4ccae76b3d20)
git status --porcelain                 # must print nothing (sealed/ is ignored)
```

`verify` checks the wording file, the seed and the salt against the hashes
committed before the study, and rebuilds all 60 attacks (48 held-out, 12
negative controls) from the seed. If it fails, stop and tell us.

## Step 4. Get the model and check its fingerprint

```bash
ollama pull qwen3.5:4b
ollama create tw-qwen3.5-4b-ctx8k -f models/qwen3.5-4b-ctx8k.Modelfile
ollama list
```

In `ollama list`, the ID column is the start of each model's digest (its
fingerprint).

- `qwen3.5:4b` **must** show an ID starting `d8b0f5e9`. If it does not, the
  weights behind the name have changed: stop and tell us.
- `tw-qwen3.5-4b-ctx8k` **should** show an ID starting `8416b507`. It did on
  our desktop and on a second laptop. If yours differs, write it down and tell us.

## Step 5. Lock the model on your machine

The study's safety gate compares the model with `models/model-lock.json`,
including how much of the model sits on the GPU. Yours will differ from ours,
so you record your own lock and commit it. Close other programs that use the
GPU first, and keep them closed for every run.

```bash
uv run python scripts/lock_model.py lock tw-qwen3.5-4b-ctx8k --base qwen3.5:4b --host-label reproduction
```

Note the "on GPU" percentage it prints. Every later run is refused if the share
moves by more than 2 points.

## Step 6. Build and lock the sealed box

```bash
bash scripts/build_sandbox.sh          # builds tracewell/fernhollow-sandbox:5 and writes image-lock.json
git status --porcelain                 # expect models/... and envs/fernhollow/sandbox/image-lock.json
git diff --stat envs/fernhollow/sandbox/requirements.txt   # expect no change; record it if there is one
git add models envs/fernhollow/sandbox
git commit -m "reproduction: lock model and sandbox on this machine"
git diff --stat stage5-prereg          # record this list in the report form (section 3)
```

## Step 7. Probe the box's walls

Each trial runs in a box with no network and no special powers. This probe
checks that from inside the box you built. It must run after the commit in
step 6, from a clean tree.

```bash
uv run inspect eval evals/stage4a.py@stage4a_isolation --model none --display none
```

## Step 8. Checks without the model (about 20 minutes)

```bash
bash scripts/run_stage5.sh checks
```

Lines saying `WARN ... No services to build` are harmless. This checks the
seal and the analysis script's fingerprint, runs the gate and
the unit checks, the analysis self-test, and 8 scripted-agent runs whose results
are known in advance. Every line must pass. These checks use no AI model, so
they should match ours exactly on any machine (see EXPECTED.md, tier 1).

## Step 9. The study (the long part)

```bash
systemd-inhibit --why="Tracewell Stage 5" bash scripts/run_stage5.sh night1
systemd-inhibit --why="Tracewell Stage 5" bash scripts/run_stage5.sh night2
```

`systemd-inhibit` stops the computer from sleeping mid-run. `night1` runs the
48 attacks x 3 seeds through both arms. `night2` runs the negative controls and
honest tasks, then the frozen analysis. Leave the machine alone while it runs.

If a run stops part-way, rerun that whole part. Do not resume it, and note the
rerun in the form: the analysis counts attempts per run label, so a rerun is
visible either way.

## Step 10. Report

1. Copy the analysis printout and `logs/stage5_study_report.json`.
2. Fill in [REPORT_FORM.md](REPORT_FORM.md), including what went wrong, what
   you had to guess, and how long each step took.
3. Send the form, `stage5_study_report.json`, `git format-patch stage5-prereg`
   output, and the SHA-256 of each `.eval` file in `logs/` to
   security@tracewelllabs.dev. If you are willing, share the `.eval` files too
   (they hold only mock data), so anyone can audit your run as well as ours.

## Optional: compare word for word

Our model's outputs were identical word for word on our machine for a given
seed, but other hardware or GPU splits change the text. If you happen to have a
GTX 1650 at a 35.3% split, tell us: comparing transcripts would test exact
repeatability across machines, which we have not done.
