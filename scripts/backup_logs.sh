#!/usr/bin/env bash
# Back up the raw run logs (logs/) to a second place, append-only, with a hash
# manifest. See docs/BACKUP.md for the why and the setup.
#
#   scripts/backup_logs.sh DEST            copy new files, write a manifest, check it, lock the copy
#   scripts/backup_logs.sh --verify DEST   only re-check every file in DEST against the latest manifest
#
# DEST is a folder on this machine (for example a USB drive) or user@host:/path
# on another machine you can reach over SSH (for example the laptop).
#
# What it promises:
#   - Never overwrites or deletes anything already in DEST (append-only).
#   - Writes DEST/manifests/<time>.sha256 listing every file in logs/ with its SHA-256.
#   - Checks the copy in DEST against that manifest, then makes DEST read-only.
#   - Warns loudly if a file already in DEST differs from the one in logs/
#     (raw logs should never change after a run, so that would need explaining).
#   - Refuses to run while an Inspect run is going, so it never freezes a half-written log.
set -euo pipefail

usage() { echo "usage: $0 [--verify] DEST" >&2; exit 2; }
verify_only=0
if [[ "${1:-}" == "--verify" ]]; then verify_only=1; shift; fi
[[ $# -eq 1 ]] || usage
dest="${1%/}"

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
src="$repo_root/logs"

# Remote destinations look like user@host:/path or host:/path.
if [[ "$dest" =~ ^([^/:]+):(/.*)$ ]]; then
  host="${BASH_REMATCH[1]}"; dpath="${BASH_REMATCH[2]}"
  on_dest() { ssh "$host" "$1"; }
else
  host=""; dpath="$dest"
  on_dest() { bash -c "$1"; }
fi
q() { printf '%q' "$1"; }   # quote a path for the remote shell

verify() {
  echo "Checking $dest against its latest manifest..."
  on_dest "set -e; cd $(q "$dpath"); m=\$(ls manifests/*.sha256 | sort | tail -n 1); \
    echo \"  manifest: \$m (\$(wc -l < \"\$m\") files)\"; \
    cd logs && sha256sum --quiet -c \"../\$m\" && echo '  OK  every file matches'"
}

if [[ $verify_only -eq 1 ]]; then verify; exit 0; fi

[[ -d "$src" ]] || { echo "No logs/ folder in $repo_root: nothing to back up." >&2; exit 1; }
if pgrep -f "inspect eval" >/dev/null 2>&1; then
  echo "An Inspect run is going (pgrep found 'inspect eval'). Run this after it finishes." >&2
  exit 1
fi

manifest="$(mktemp)"
trap 'rm -f "$manifest"' EXIT
echo "Hashing every file in logs/ ..."
(cd "$src" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum) > "$manifest"
echo "  $(wc -l < "$manifest") files"
chmod 644 "$manifest"

# Unlock folders (not files) so new files can be added, then copy.
on_dest "mkdir -p $(q "$dpath/logs") $(q "$dpath/manifests") && \
  find $(q "$dpath") -type d -exec chmod u+w {} +"

echo "Looking for files that changed since an earlier backup..."
changed="$(rsync -rc --dry-run --existing --itemize-changes "$src/" "$dest/logs/" | grep '^>f' || true)"
if [[ -n "$changed" ]]; then
  echo "WARNING: these files differ from the copy already in the backup." >&2
  echo "         The backup keeps the OLD copy. Find out why before going on." >&2
  echo "$changed" | sed 's/^/           /' >&2
fi

echo "Copying new files to $dest/logs/ ..."
rsync -rt --ignore-existing --info=stats1 "$src/" "$dest/logs/"
# One manifest per backup, never replaced: pick a name that is not taken yet.
while :; do
  stamp="$(date -u +%Y-%m-%dT%H-%M-%SZ)"
  on_dest "test -e $(q "$dpath/manifests/$stamp.sha256")" || break
  sleep 1
done
rsync -t --ignore-existing "$manifest" "$dest/manifests/$stamp.sha256"

# Lock everything read-only, then check the copy.
on_dest "chmod -R a-w $(q "$dpath/logs") $(q "$dpath/manifests")"
if [[ -n "$changed" ]]; then
  echo "Skipping the full check because some files differ (see warning above)." >&2
  exit 1
fi
verify
echo "Done. Manifest: $dest/manifests/$stamp.sha256"
