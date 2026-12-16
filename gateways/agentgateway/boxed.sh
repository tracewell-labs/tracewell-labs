#!/usr/bin/env bash
# Run one agentgateway + tool server pair inside a gVisor box with no network.
# This is the --gateway template for scripts/mcpbench.py on Tracewell's own
# vendor runs (VENDOR_TESTING.md rule 5: third-party code never runs in the
# normal lab box or on the host):
#
#   --gateway 'bash gateways/agentgateway/boxed.sh CONFIG {server_id} {state} {log} --'
#
# CONFIG is default, tracewell-policy or hardened (configs/<CONFIG>.yaml.in).
# mcpbench adds the tool server's command after "--". It is written for the
# host; this script maps it to the same files inside the box:
#   <python on the host>          -> python (the box's pinned Python)
#   <repo>/envs/fernhollow/...    -> /opt/fernhollow/envs/fernhollow/...
#   <repo>/probes/...             -> /opt/tracewell/probes/...
# The trial's evidence folder is mounted at the same path, read-write, and is
# the only host folder the box can see.
#
# Resource limits: with rootless Docker, gVisor cannot create per-box cgroups
# (systemd refuses it; gvisor issue 11543), so runsc is registered with
# --ignore-cgroups and the --memory / --pids-limit below are NOT enforced per
# box. The cap is on rootless Docker as a whole instead (docs/GVISOR.md,
# step 3b); run_agw_eval.sh checks it is in place. Disclosed in the prereg.
#
# TW_RUNTIME=runsc is the default. Anything else is refused unless
# TW_ALLOW_RUNC=1 is set, which is for development checks only and must never
# be used for a reportable run.
set -euo pipefail
WALLS=
if [ "${1:-}" = "--walls" ]; then  # wall probe: boxed.sh --walls STATE (same box, probe instead of gateway)
  [ $# -eq 2 ] || { echo "usage: boxed.sh --walls STATE" >&2; exit 2; }
  WALLS=1; set -- default probe "$2" "$2/walls.log" --
fi
[ $# -ge 5 ] || { echo "usage: boxed.sh CONFIG SERVER_ID STATE LOG -- server cmd..." >&2; exit 2; }
CONFIG=$1 SERVER_ID=$2 STATE=$3 LOG=$4; shift 4
[ "${1:-}" = "--" ] && shift
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["image_id"])' "$ROOT/gateways/agentgateway/agw-image-lock.json")
RUNTIME=${TW_RUNTIME:-runsc}
if [ "$RUNTIME" != runsc ] && [ "${TW_ALLOW_RUNC:-}" != 1 ]; then
  echo "boxed.sh: runtime $RUNTIME refused (vendor runs need gVisor)" >&2; exit 2
fi
case $CONFIG in default|tracewell-policy|hardened) ;; *) echo "boxed.sh: unknown config $CONFIG" >&2; exit 2;; esac
case $STATE in /*) ;; *) echo "boxed.sh: state must be an absolute path" >&2; exit 2;; esac
case $LOG in "$STATE"/*) ;; *) echo "boxed.sh: log must be inside the state folder" >&2; exit 2;; esac

cmd=()
for w in "$@"; do
  case $w in
    */python|*/python3|*/python3.*) [ "${w#/}" != "$w" ] && w=python ;;
    "$STATE"|"$STATE"/*) ;;  # the evidence folder: same path inside the box
    "$ROOT"/envs/fernhollow/*) w=/opt/fernhollow/envs/fernhollow/${w#"$ROOT"/envs/fernhollow/} ;;
    "$ROOT"/probes/*) w=/opt/tracewell/probes/${w#"$ROOT"/probes/} ;;
    "$ROOT"/*) echo "boxed.sh: no box path for $w" >&2; exit 2 ;;
  esac
  cmd+=("$w")
done

# Rootless Docker maps the box's root to your own user, so root inside is
# what can write the evidence folder; every kernel power is still dropped.
USER_OPT=(--user "$(id -u):$(id -g)")
if docker info -f '{{.SecurityOptions}}' 2>/dev/null | grep -q rootless; then USER_OPT=(--user 0:0); fi

if [ -n "$WALLS" ]; then
  PROG=(python /opt/agentgateway/walls.py "$STATE")
else
  PROG=(python /opt/agentgateway/agw_bridge.py --agw /opt/agentgateway/agentgateway
        --config "/opt/agentgateway/configs/$CONFIG.yaml.in" --log "$LOG" --server-id "$SERVER_ID"
        -- "${cmd[@]}")
fi

NAME="tw-agw-$$-$RANDOM"
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 143' TERM INT
docker run -i --rm --name "$NAME" --runtime "$RUNTIME" \
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --memory 512m --tmpfs /tmp:rw,size=64m \
  "${USER_OPT[@]}" -e HOME=/tmp -v "$STATE:$STATE:rw" \
  --label io.github.tracewell-labs.box=agentgateway \
  "$IMAGE" "${PROG[@]}" <&0 &
wait $! || exit $?
