#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

[[ "$(uname -s)" == "Linux" ]] || { echo 'UNSUPPORTED_HOST_OS' >&2; exit 2; }
[[ "$(uname -m)" == "x86_64" ]] || { echo 'UNSUPPORTED_HOST_ARCHITECTURE' >&2; exit 2; }
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo 'KVM_ACCESS_UNAVAILABLE' >&2; exit 2; }
for tool in python3 gcc mke2fs debugfs e2fsck curl tar; do
  command -v "$tool" >/dev/null || { echo "REQUIRED_TOOL_MISSING:$tool" >&2; exit 2; }
done
command -v codex >/dev/null || { echo 'CODEX_CLI_NOT_INSTALLED' >&2; exit 2; }
PYTHONPATH="$ROOT/src" python3 -m crumple_zone.guest_locks check-codex-version "$(codex --version)" >/dev/null

"$ROOT/scripts/setup-phase1.sh"
"$ROOT/scripts/build-phase2-rootfs.sh"
"$ROOT/scripts/build-phase3-rootfs.sh"

PYTHONPATH="$ROOT/src" python3 -m crumple_zone.guest_locks verify \
  --guest-dir "$ROOT/.crumple/cache/guest" \
  --require crumple-lifecycle-init \
  --require rootfs-phase1.ext4 \
  --require crumple-phase2-init \
  --require crumple-http-forwarder \
  --require crumple-mcp-proxy \
  --require rootfs-phase2.ext4 \
  --require crumple-phase3-init \
  --require rootfs-phase3.ext4

python3 -m venv --clear "$ROOT/.crumple/venv"
"$ROOT/.crumple/venv/bin/python" -m pip install --no-deps --no-build-isolation "$ROOT"
install -d "$HOME/.local/bin"
rm -f "$HOME/.local/bin/crumple"
{
  printf '%s\n' '#!/usr/bin/env bash'
  printf 'export CRUMPLE_REPOSITORY=%q\n' "$ROOT"
  printf 'exec %q "$@"\n' "$ROOT/.crumple/venv/bin/crumple"
} > "$HOME/.local/bin/crumple"
chmod 0755 "$HOME/.local/bin/crumple"
echo 'CRUMPLE_SETUP_COMPLETE'
