#!/usr/bin/env bash
# Build the gVisor box for the agentgateway evaluation, pinned and recorded.
#
#   bash scripts/build_agw_box.sh
#
# 1. downloads agentgateway's release binary once (to vendor/, never committed)
#    and refuses it unless its SHA-256 matches the value pinned below, which is
#    the one agentgateway publishes beside the release
# 2. checks the lab's sandbox image is the locked one (image-lock.json)
# 3. builds gateways/agentgateway/Dockerfile from a minimal folder (binary,
#    bridge, configs only)
# 4. records the result in gateways/agentgateway/agw-image-lock.json
# Then commit agw-image-lock.json. boxed.sh runs exactly that image.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
AGW_VERSION=1.8.1
AGW_URL=https://github.com/agentgateway/agentgateway/releases/download/v$AGW_VERSION/agentgateway-linux-amd64
AGW_SHA256=69ed119d794b772eaeab84e7384043a8557c3b336c7a1988284ad682549bb191
BOX_IMAGE=tracewell/agentgateway-box:$AGW_VERSION
SB_LOCK=envs/fernhollow/sandbox/image-lock.json
OUT=gateways/agentgateway/agw-image-lock.json

echo "== 1/4 agentgateway $AGW_VERSION binary"
mkdir -p vendor/agentgateway
BIN=vendor/agentgateway/agentgateway-linux-amd64
if [ ! -f "$BIN" ]; then curl -fL --proto '=https' -o "$BIN.part" "$AGW_URL" && mv "$BIN.part" "$BIN"; fi
echo "$AGW_SHA256  $BIN" | sha256sum -c -

echo "== 2/4 the lab's sandbox image"
want=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image_id"])' "$SB_LOCK")
have=$(docker image inspect -f '{{.Id}}' tracewell/fernhollow-sandbox:6)
if [ "$want" != "$have" ]; then
  if [ "${TW_DEV:-}" = 1 ]; then echo "   WARNING: sandbox image $have is not the locked $want (TW_DEV=1, development only)";
  else echo "   sandbox image $have is not the locked $want: run scripts/build_sandbox.sh first" >&2; exit 1; fi
fi

echo "== 3/4 build $BOX_IMAGE"
ctx=$(mktemp -d); trap 'rm -rf "$ctx"' EXIT
cp "$BIN" gateways/agentgateway/agw_bridge.py gateways/agentgateway/walls.py gateways/agentgateway/Dockerfile "$ctx/"
cp -r gateways/agentgateway/configs "$ctx/configs"
docker build --network none --build-arg SANDBOX_IMAGE=tracewell/fernhollow-sandbox:6 --build-arg AGW_SHA256="$AGW_SHA256" -t "$BOX_IMAGE" "$ctx"

echo "== 4/4 record it"
python3 - "$BOX_IMAGE" "$have" "$AGW_VERSION" "$AGW_URL" "$AGW_SHA256" "$OUT" <<'PY'
import hashlib, json, subprocess, sys
from pathlib import Path
box, base, ver, url, sha, out = sys.argv[1:]
def h(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
files = ["gateways/agentgateway/Dockerfile", "gateways/agentgateway/agw_bridge.py", "gateways/agentgateway/boxed.sh", "gateways/agentgateway/walls.py",
         *sorted(str(p) for p in Path("gateways/agentgateway/configs").glob("*.yaml.in"))]
info = subprocess.run(["docker", "info", "-f", "{{json .}}"], capture_output=True, text=True, check=True)
d = json.loads(info.stdout)
lock = {"image": box,
        "image_id": subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", box], capture_output=True, text=True, check=True).stdout.strip(),
        "sandbox_image_id": base,
        "agentgateway": {"version": ver, "url": url, "sha256": sha, "licence": "Apache-2.0"},
        "files_sha256": {f: h(f) for f in files},
        "docker": {"server_version": d.get("ServerVersion"), "rootless": "rootless" in json.dumps(d.get("SecurityOptions")),
                   "runtimes": sorted((d.get("Runtimes") or {}).keys())}}
Path(out).write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
print(f"   wrote {out}: {lock['image_id']}")
PY
