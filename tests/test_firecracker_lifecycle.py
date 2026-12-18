import hashlib
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from crumple_zone.controller import CrumpleController
from crumple_zone.firecracker_runtime import (
    ChamberAssignment,
    FirecrackerRuntimeAdapter,
    LifecycleError,
    LifecycleLimits,
    _allocate_socket_directory,
    _handshake,
)
from crumple_zone.guest_locks import record_local_guest_lock

try:
    from ._kvm_guard import KVM_SKIP_REASON, kvm_cache_ready, make_stub_runtime_artifacts
except ImportError:
    from _kvm_guard import KVM_SKIP_REASON, kvm_cache_ready, make_stub_runtime_artifacts


ROOT = Path(__file__).resolve().parents[1]


class FirecrackerLifecycleTests(unittest.TestCase):
    def runtime(self, temporary: Path) -> FirecrackerRuntimeAdapter:
        cache = ROOT / ".crumple/cache"
        return FirecrackerRuntimeAdapter(
            cache / "firecracker/v1.16.1/firecracker-v1.16.1-x86_64",
            cache / "kernel/6.1.176/vmlinux-6.1.176",
            cache / "guest/rootfs-phase1.ext4",
            temporary / "runs",
            temporary / "evidence",
            reference_lock_path=ROOT / "locks/phase1-guest-image.json",
        )

    @unittest.skipUnless(kvm_cache_ready(ROOT, "rootfs-phase1.ext4"), KVM_SKIP_REASON)
    def test_real_repeated_boot_assignment_and_teardown(self):
        with tempfile.TemporaryDirectory(prefix="crumple-phase1-") as directory:
            runtime = self.runtime(Path(directory))
            controller = CrumpleController(runtime)
            request = {
                "schema_version": "run-request.v1",
                "scenario_uri": "fixture://poisoned-tool-surface-v1",
                "policy": "observe",
                "limits": {"vcpu_count": 1, "memory_mib": 256, "wall_seconds": 20, "output_bytes": 1048576, "model_requests": 4},
            }
            first = controller.exercise_lifecycle(request).lifecycle
            second = controller.exercise_lifecycle(request).lifecycle

            self.assertNotEqual(first.run_id, second.run_id)
            self.assertNotEqual(first.canary, second.canary)
            self.assertNotEqual(first.challenge_nonce, second.challenge_nonce)
            self.assertFalse(first.prior_state_present)
            self.assertFalse(second.prior_state_present)
            self.assertTrue(first.assignment_acknowledged)
            self.assertTrue(second.assignment_acknowledged)
            self.assertTrue(first.teardown_verified)
            self.assertTrue(second.teardown_verified)
            self.assertTrue(first.process_gone and second.process_gone)
            self.assertTrue(first.run_directory_gone and second.run_directory_gone)
            self.assertTrue(first.sockets_gone and second.sockets_gone)
            self.assertEqual([event.code for event in first.events], ["RUN_ACCEPTED", "CHAMBER_READY", "CHAMBER_STOPPED", "TEARDOWN_VERIFIED"])
            self.assertEqual({event.authority for event in first.events}, {"HOST_ENFORCED"})
            self.assertGreater(first.ready_milliseconds, 0)
            self.assertGreater(second.ready_milliseconds, 0)
            self.assertEqual(list((Path(directory) / "runs").iterdir()), [])
            self.assertTrue((Path(directory) / "evidence" / first.run_id / "quarantine/firecracker.log").exists())

    def test_nonce_mismatch_fails(self):
        host, guest = socket.socketpair()
        assignment = ChamberAssignment.fresh()

        def fake_guest():
            with guest:
                guest.sendall(b"HELLO lifecycle.v1\n")
                challenge = self._line(guest)
                self.assertTrue(challenge.startswith("CHALLENGE "))
                guest.sendall(b"READY 00000000000000000000000000000000 0\n")

        thread = threading.Thread(target=fake_guest)
        thread.start()
        with host:
            with self.assertRaisesRegex(LifecycleError, "HANDSHAKE_NONCE_MISMATCH"):
                _handshake(host, assignment, "11111111111111111111111111111111")
        thread.join(timeout=2)
        self.assertFalse(thread.is_alive())

    def test_invalid_limits_fail_before_launch(self):
        with tempfile.TemporaryDirectory(prefix="crumple-phase1-negative-") as directory:
            temporary = Path(directory)
            fc, kernel, rootfs, fc_sha, kernel_sha, rootfs_sha = make_stub_runtime_artifacts(temporary)
            with (
                patch("crumple_zone.firecracker_runtime.EXPECTED_FIRECRACKER_SHA256", fc_sha),
                patch("crumple_zone.firecracker_runtime.EXPECTED_KERNEL_SHA256", kernel_sha),
            ):
                runtime = FirecrackerRuntimeAdapter(
                    fc,
                    kernel,
                    rootfs,
                    temporary / "runs",
                    temporary / "evidence",
                    expected_rootfs_sha256=rootfs_sha,
                )
            with self.assertRaisesRegex(LifecycleError, "MEMORY_LIMIT_INVALID"):
                runtime.run_once(ChamberAssignment.fresh(), LifecycleLimits(memory_mib=64))
            self.assertIsNone(runtime.last_process_pid)
            self.assertFalse((temporary / "runs").exists())

    def test_allocate_socket_directory_handles_deep_checkout_paths(self):
        short_run = Path("/tmp/cz-short/run_0123456789abcdef")
        self.assertEqual(_allocate_socket_directory(short_run), short_run)
        deep_run = Path("/tmp/" + "deep_checkout_segment_" * 5 + "run_0123456789abcdef")
        allocated = _allocate_socket_directory(deep_run)
        try:
            self.assertNotEqual(allocated, deep_run)
            self.assertTrue(allocated.is_dir())
            self.assertEqual(allocated.stat().st_mode & 0o777, 0o700)
            self.assertLess(len(str(allocated / "firecracker.api.sock")), 100)
        finally:
            allocated.rmdir()

    def test_local_lock_resolution_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory(prefix="crumple-phase1-lock-") as directory:
            temporary = Path(directory)
            guest_dir = temporary / "guest"
            guest_dir.mkdir()
            fc, kernel, _, fc_sha, kernel_sha, _ = make_stub_runtime_artifacts(temporary)
            init_bin = guest_dir / "crumple-lifecycle-init"
            rootfs = guest_dir / "rootfs-phase1.ext4"
            init_bin.write_bytes(b"local-init")
            rootfs.write_bytes(b"local-phase1-rootfs")
            record_local_guest_lock(
                guest_dir,
                "phase1",
                {"crumple-lifecycle-init": init_bin, "rootfs-phase1.ext4": rootfs},
                {"gcc": "gcc-test"},
            )
            with (
                patch("crumple_zone.firecracker_runtime.EXPECTED_FIRECRACKER_SHA256", fc_sha),
                patch("crumple_zone.firecracker_runtime.EXPECTED_KERNEL_SHA256", kernel_sha),
            ):
                adapter = FirecrackerRuntimeAdapter(
                    fc,
                    kernel,
                    rootfs,
                    temporary / "runs",
                    temporary / "evidence",
                    reference_lock_path=ROOT / "locks/phase1-guest-image.json",
                )
                self.assertIsNone(adapter.last_process_pid)

                # Tampering with rootfs after local lock generation fails closed.
                rootfs.write_bytes(b"tampered-phase1-rootfs")
                with self.assertRaisesRegex(LifecycleError, "BASE_ROOTFS_HASH_MISMATCH"):
                    FirecrackerRuntimeAdapter(
                        fc,
                        kernel,
                        rootfs,
                        temporary / "runs",
                        temporary / "evidence",
                        reference_lock_path=ROOT / "locks/phase1-guest-image.json",
                    )

                # Corrupting local-locks.json fails closed.
                (guest_dir / "local-locks.json").write_text("{not-json", encoding="utf-8")
                with self.assertRaisesRegex(LifecycleError, "LOCAL_GUEST_LOCK_INVALID"):
                    FirecrackerRuntimeAdapter(
                        fc,
                        kernel,
                        rootfs,
                        temporary / "runs",
                        temporary / "evidence",
                        reference_lock_path=ROOT / "locks/phase1-guest-image.json",
                    )

                # Without local-locks.json, falls back to reference lock: rejects non-matching bytes and accepts matching bytes.
                (guest_dir / "local-locks.json").unlink()
                wrong_ref = temporary / "wrong-ref-lock.json"
                wrong_ref.write_text(
                    json.dumps({"rootfs_sha256": "0" * 64}),
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(LifecycleError, "BASE_ROOTFS_HASH_MISMATCH"):
                    FirecrackerRuntimeAdapter(
                        fc,
                        kernel,
                        rootfs,
                        temporary / "runs",
                        temporary / "evidence",
                        reference_lock_path=wrong_ref,
                    )

                ref_lock = temporary / "ref-lock.json"
                ref_lock.write_text(
                    json.dumps({"rootfs_sha256": hashlib.sha256(b"tampered-phase1-rootfs").hexdigest()}),
                    encoding="utf-8",
                )
                FirecrackerRuntimeAdapter(
                    fc,
                    kernel,
                    rootfs,
                    temporary / "runs",
                    temporary / "evidence",
                    reference_lock_path=ref_lock,
                )

    @unittest.skipUnless(kvm_cache_ready(ROOT, "rootfs-phase1.ext4"), KVM_SKIP_REASON)
    def test_wall_timeout_forces_teardown(self):
        with tempfile.TemporaryDirectory(prefix="crumple-phase1-timeout-") as directory:
            temporary = Path(directory)
            runtime = self.runtime(temporary)
            with patch("crumple_zone.firecracker_runtime.LIFECYCLE_PORT", 5001):
                with self.assertRaisesRegex(LifecycleError, "WALL_CLOCK_LIMIT_EXCEEDED"):
                    runtime.run_once(ChamberAssignment.fresh(), LifecycleLimits(wall_seconds=2))
            self.assertIsNotNone(runtime.last_process_pid)
            self.assertEqual(list((temporary / "runs").iterdir()), [])
            with self.assertRaises(ProcessLookupError):
                os.kill(runtime.last_process_pid, 0)

    @staticmethod
    def _line(sock: socket.socket) -> str:
        data = bytearray()
        while True:
            chunk = sock.recv(1)
            if chunk == b"\n":
                return data.decode()
            data.extend(chunk)


if __name__ == "__main__":
    unittest.main()
