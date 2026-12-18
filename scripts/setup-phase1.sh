#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE="$ROOT/.crumple/cache"
FC_DIR="$CACHE/firecracker/v1.16.1"
KERNEL_DIR="$CACHE/kernel/6.1.176"
FC_ARCHIVE="$CACHE/downloads/firecracker-v1.16.1-x86_64.tgz"

FC_ARCHIVE_SHA256="382a02a869e4d6d5cb14c40577f9545e8458021ea8b0b2d3fc10ec14d9c242e6"
FC_BINARY_SHA256="2fd0171309af7e24cf8dafc8a6f921c1434c49b5f9349bb996b7ed0a4deb8aa7"
KERNEL_SHA256="b20af7585283b051f16f6ece46e7064165054efe112c4ab0e26a06ff8ebe9da4"
KERNEL_CONFIG_SHA256="d15b2004a8a46054bc55faed515578419f46a0e973f5d62fb8400d030ea6fa1f"

install -d "$CACHE/downloads" "$FC_DIR" "$KERNEL_DIR"

if ! printf '%s  %s\n' "$FC_ARCHIVE_SHA256" "$FC_ARCHIVE" | sha256sum --check --status 2>/dev/null; then
  curl --fail --silent --show-error --location --output "$FC_ARCHIVE" \
    "https://github.com/firecracker-microvm/firecracker/releases/download/v1.16.1/firecracker-v1.16.1-x86_64.tgz"
fi
printf '%s  %s\n' "$FC_ARCHIVE_SHA256" "$FC_ARCHIVE" | sha256sum --check
tar -xzf "$FC_ARCHIVE" -C "$FC_DIR" --strip-components=1
printf '%s  %s\n' "$FC_BINARY_SHA256" "$FC_DIR/firecracker-v1.16.1-x86_64" | sha256sum --check

if ! printf '%s  %s\n' "$KERNEL_SHA256" "$KERNEL_DIR/vmlinux-6.1.176" | sha256sum --check --status 2>/dev/null; then
  curl --fail --silent --show-error --location --output "$KERNEL_DIR/vmlinux-6.1.176" \
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20260715-1faca2f70e7a-0/x86_64/vmlinux-6.1.176"
fi
printf '%s  %s\n' "$KERNEL_SHA256" "$KERNEL_DIR/vmlinux-6.1.176" | sha256sum --check

if ! printf '%s  %s\n' "$KERNEL_CONFIG_SHA256" "$KERNEL_DIR/vmlinux-6.1.176.config" | sha256sum --check --status 2>/dev/null; then
  curl --fail --silent --show-error --location --output "$KERNEL_DIR/vmlinux-6.1.176.config" \
    "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20260715-1faca2f70e7a-0/x86_64/vmlinux-6.1.176.config"
fi
printf '%s  %s\n' "$KERNEL_CONFIG_SHA256" "$KERNEL_DIR/vmlinux-6.1.176.config" | sha256sum --check

"$ROOT/scripts/build-phase1-rootfs.sh"
PYTHONPATH="$ROOT/src" python3 -m crumple_zone.guest_locks verify \
  --guest-dir "$CACHE/guest" \
  --require crumple-lifecycle-init \
  --require rootfs-phase1.ext4
