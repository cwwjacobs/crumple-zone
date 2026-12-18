"""Shared helpers for guarding live KVM Firecracker integration tests."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path


KVM_SKIP_REASON = (
    "Requires readable/writable /dev/kvm and populated .crumple/cache/ "
    "(run ./scripts/setup.sh first)"
)


def kvm_cache_ready(root: Path, rootfs_name: str) -> bool:
    cache = root / ".crumple/cache"
    return (
        os.access("/dev/kvm", os.R_OK | os.W_OK)
        and (cache / "firecracker/v1.16.1/firecracker-v1.16.1-x86_64").is_file()
        and (cache / "kernel/6.1.176/vmlinux-6.1.176").is_file()
        and (cache / "guest" / rootfs_name).is_file()
    )


def make_stub_runtime_artifacts(directory: Path) -> tuple[Path, Path, Path, str, str, str]:
    stub_dir = directory / "stub-artifacts"
    stub_dir.mkdir(parents=True, exist_ok=True)
    firecracker = stub_dir / "firecracker"
    kernel = stub_dir / "vmlinux"
    rootfs = stub_dir / "rootfs.ext4"
    fc_bytes = b"stub-firecracker-binary"
    kernel_bytes = b"stub-guest-kernel"
    rootfs_bytes = b"stub-guest-rootfs"
    firecracker.write_bytes(fc_bytes)
    kernel.write_bytes(kernel_bytes)
    rootfs.write_bytes(rootfs_bytes)
    return (
        firecracker,
        kernel,
        rootfs,
        hashlib.sha256(fc_bytes).hexdigest(),
        hashlib.sha256(kernel_bytes).hexdigest(),
        hashlib.sha256(rootfs_bytes).hexdigest(),
    )
