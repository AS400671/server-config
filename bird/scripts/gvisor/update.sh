#!/usr/bin/env bash
# cron: 0 2 * * 0 /directory/gvisor/update.sh >> /directory/gvisor/update.log 2>&1
# ONLY use this script only if you haven't installed through distro repo method (NOT RECOMMENDED)

set -euo pipefail

ARCH="$(uname -m)"
BASE="https://storage.googleapis.com/gvisor/releases/release/latest/${ARCH}"
BIN_DIR="/usr/local/bin"
TMP="$(mktemp -d)"

cleanup() {
  rm -rf "$TMP"
}
trap cleanup EXIT

cd "$TMP"

curl -fL --retry 3 --retry-delay 2 -O "$BASE/runsc"
curl -fL --retry 3 --retry-delay 2 -O "$BASE/runsc.sha512"
curl -fL --retry 3 --retry-delay 2 -O "$BASE/containerd-shim-runsc-v1"
curl -fL --retry 3 --retry-delay 2 -O "$BASE/containerd-shim-runsc-v1.sha512"

sha512sum -c runsc.sha512
sha512sum -c containerd-shim-runsc-v1.sha512

changed=0

for f in runsc containerd-shim-runsc-v1; do
  chmod 0755 "$f"

  if [[ ! -x "$BIN_DIR/$f" ]] || ! cmp -s "$f" "$BIN_DIR/$f"; then
    install -m 0755 -o root -g root "$f" "$BIN_DIR/$f.new"
    mv -f "$BIN_DIR/$f.new" "$BIN_DIR/$f"
    changed=1
  fi
done

if [[ "$changed" -eq 1 ]]; then
  echo "gVisor updated."
  if systemctl is-active --quiet docker.service; then
    systemctl reload docker.service || true
  fi
else
  echo "gVisor already up to date."
fi
