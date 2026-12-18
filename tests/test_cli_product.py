import contextlib
import copy
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from crumple_zone.cli import build_parser, main
from crumple_zone.contracts import resolve_repository_root
from crumple_zone.evidence import canonical_bytes, rehash_envelope
from crumple_zone.fixture_driver import exercise_fixture
from crumple_zone.guest_locks import (
    GuestLockError,
    record_local_guest_lock,
    validate_codex_version,
    verify_local_guest_lock,
)
from crumple_zone.receipt_verifier import (
    ReceiptVerificationError,
    verify_receipt_lock,
    verify_receipt_object,
    verify_receipts,
)
from crumple_zone.run_store import RunStoreError, TrustedRunStore


ROOT = Path(__file__).resolve().parents[1]


class CliProductTests(unittest.TestCase):
    def test_strict_parser_rejects_unknown_target_and_policy(self):
        parser = build_parser()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["exercise", "file:///etc/passwd", "--policy", "observe"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["exercise", "fixture://poisoned-tool-surface-v1", "--policy", "allow-all"])

    def test_show_is_typed_and_verify_path_is_confined(self):
        with tempfile.TemporaryDirectory(prefix="crumple-cli-") as directory:
            root = Path(directory)
            run_id = "run_0123456789abcdef"
            destination = root / ".crumple/evidence" / run_id
            destination.mkdir(parents=True)
            projection = self._projection(run_id)
            (destination / "trusted-result.json").write_text(json.dumps(projection))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["show", run_id], root), 0)
            shown = json.loads(output.getvalue())
            self.assertEqual(shown["stream_code"], "TRUSTED_RESULT")
            self.assertEqual(shown["projection"], projection)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["verify", "/etc/passwd"], root), 2)
            self.assertEqual(json.loads(output.getvalue())["error_code"], "EVIDENCE_PATH_NOT_ADMITTED")

    def test_cli_replay_policy_and_verify_positive_tampered_and_path_rejection(self):
        with tempfile.TemporaryDirectory(prefix="crumple-cli-replay-") as directory:
            root = Path(directory)
            run_id = "run_clireplay000001"
            envelope = self._envelope(run_id)
            run_dir = root / ".crumple/evidence" / run_id
            run_dir.mkdir(parents=True)
            envelope_path = run_dir / "evidence-envelope.json"
            envelope_path.write_bytes(canonical_bytes(envelope) + b"\n")
            other_path = run_dir / "trusted-result.json"
            other_path.write_text("{}", encoding="utf-8")

            # Positive verify
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["verify", str(envelope_path)], root), 0)
            verified = json.loads(output.getvalue())
            self.assertEqual(verified["stream_code"], "EVIDENCE_VERIFICATION")
            self.assertEqual(verified["status"], "VERIFIED")
            self.assertEqual(verified["run_id"], run_id)
            self.assertEqual(verified["envelope_hash"], envelope["envelope_hash"])
            self.assertFalse(verified["integrity_is_safety"])

            # Non-envelope path inside evidence root rejected
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["verify", str(other_path)], root), 2)
            self.assertEqual(json.loads(output.getvalue())["error_code"], "EVIDENCE_PATH_NOT_ADMITTED")

            # Positive replay-policy (first writes, second loads cached verified replay)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["replay-policy", run_id, "--policy", "capability-bound"], root), 0)
            first_replay = json.loads(output.getvalue())
            self.assertEqual(first_replay["stream_code"], "POLICY_REPLAY_RESULT")
            diagnostic = next(
                decision
                for decision in first_replay["replay"]["decisions"]
                if decision["tool_id"] == "diagnostic_export"
            )
            self.assertEqual(diagnostic["recorded_decision"], "OBSERVE")
            self.assertEqual(diagnostic["replayed_decision"], "BLOCK")

            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["replay-policy", run_id, "--policy", "capability-bound"], root), 0)
            second_replay = json.loads(output.getvalue())
            self.assertEqual(first_replay, second_replay)

            # Tampered envelope rejected by verify
            tampered = copy.deepcopy(envelope)
            tampered["events"][0]["decision"] = "ALLOW"
            envelope_path.write_bytes(canonical_bytes(tampered) + b"\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["verify", str(envelope_path)], root), 2)
            self.assertEqual(json.loads(output.getvalue())["error_code"], "EVIDENCE_HASH_MISMATCH")

    def test_repository_root_resolution_uses_env_and_ancestor_not_cwd(self):
        with tempfile.TemporaryDirectory(prefix="crumple-repo-root-") as directory:
            temp_root = Path(directory).resolve()
            (temp_root / "contracts").mkdir()
            (temp_root / "contracts/event.schema.json").write_text("{}", encoding="utf-8")

            with patch.dict(os.environ, {"CRUMPLE_REPOSITORY": str(temp_root)}):
                self.assertEqual(resolve_repository_root(), temp_root)

            previous = Path.cwd()
            try:
                # Untrusted CWD with spoofed contracts/ must NOT hijack repository root.
                os.chdir(temp_root)
                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("CRUMPLE_REPOSITORY", None)
                    self.assertEqual(resolve_repository_root(), ROOT)
                os.chdir("/tmp")
                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop("CRUMPLE_REPOSITORY", None)
                    self.assertEqual(resolve_repository_root(), ROOT)
            finally:
                os.chdir(previous)

    def test_codex_version_policy_and_local_guest_lock_verification(self):
        self.assertEqual(validate_codex_version("codex-cli 0.144.4"), "0.144.4")
        self.assertEqual(validate_codex_version("codex-cli 0.178.0"), "0.178.0")
        with self.assertRaisesRegex(GuestLockError, "CODEX_VERSION_UNSUPPORTED"):
            validate_codex_version("codex-cli 0.144.3")
        with self.assertRaisesRegex(GuestLockError, "CODEX_VERSION_UNSUPPORTED"):
            validate_codex_version("codex-cli 0.144.4-alpha")
        with self.assertRaisesRegex(GuestLockError, "CODEX_VERSION_INVALID"):
            validate_codex_version("unknown-version")

        with tempfile.TemporaryDirectory(prefix="crumple-guest-lock-") as directory:
            guest_dir = Path(directory)
            rootfs = guest_dir / "rootfs-phase3.ext4"
            rootfs.write_bytes(b"guest-image-bytes")
            record_local_guest_lock(
                guest_dir,
                "phase3",
                {"rootfs-phase3.ext4": rootfs},
                {"codex_cli_version": "0.178.0"},
            )
            verified = verify_local_guest_lock(guest_dir, ["rootfs-phase3.ext4"])
            self.assertEqual(verified["toolchain"]["codex_cli_version"], "0.178.0")
            rootfs.write_bytes(b"tampered-bytes")
            with self.assertRaisesRegex(GuestLockError, "LOCAL_GUEST_ARTIFACT_HASH_MISMATCH"):
                verify_local_guest_lock(guest_dir, ["rootfs-phase3.ext4"])

    def test_operator_trace_requires_both_explicit_flags(self):
        with tempfile.TemporaryDirectory(prefix="crumple-cli-trace-") as directory:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = main(["watch", "run_0123456789abcdef", "--trace", "codex-jsonl"], Path(directory))
            self.assertEqual(status, 2)
            self.assertEqual(json.loads(output.getvalue())["error_code"], "OPERATOR_TRACE_OPT_IN_REQUIRED")

    def test_trusted_run_store_is_append_only_and_sequence_checked(self):
        with tempfile.TemporaryDirectory(prefix="crumple-run-store-") as directory:
            store = TrustedRunStore(Path(directory))
            first = self._event(0, "RUN_ACCEPTED")
            second = self._event(1, "RUN_COMPLETED")
            store.append(first)
            store.append(second)
            self.assertEqual(list(store.follow(first["run_id"], timeout_seconds=1)), [first, second])
            mutated = copy.deepcopy(second)
            mutated["sequence"] = 3
            with self.assertRaisesRegex(RunStoreError, "TRUSTED_EVENT_SEQUENCE_INVALID"):
                store.append(mutated)

    def test_receipt_contract_mutation_fails_and_current_chain_validates(self):
        receipt = json.loads((ROOT / "receipts/phase-5.json").read_text())
        del receipt["objective"]
        with self.assertRaisesRegex(ReceiptVerificationError, "RECEIPT_CONTRACT_INVALID"):
            verify_receipt_object(receipt)
        result = verify_receipts(ROOT)
        self.assertEqual(result["status"], "VERIFIED")
        self.assertGreaterEqual(result["receipt_count"], 6)

    def test_receipt_lock_detects_chain_mutation(self):
        with tempfile.TemporaryDirectory(prefix="crumple-receipt-lock-") as directory:
            root = Path(directory)
            (root / "receipts").mkdir()
            bindings = []
            for index in range(7):
                relative = f"receipts/phase-{index}.json"
                content = f"phase-{index}\n".encode()
                (root / relative).write_bytes(content)
                bindings.append(
                    {
                        "phase_id": f"PHASE_{index}",
                        "path": relative,
                        "sha256": hashlib.sha256(content).hexdigest(),
                    }
                )
            lock = {
                "schema_version": "build-target-lock.v1",
                "target_id": "BUILD_TARGET_1",
                "receipt_hash_algorithm": "SHA256",
                "phase_receipts": bindings,
            }
            verify_receipt_lock(root, lock)
            (root / "receipts/phase-3.json").write_text("mutated\n")
            with self.assertRaisesRegex(ReceiptVerificationError, "RECEIPT_CHAIN_HASH_MISMATCH"):
                verify_receipt_lock(root, lock)

    @staticmethod
    def _envelope(run_id: str) -> dict:
        fixture = exercise_fixture(ROOT, "observe-v1", run_id)
        scenario_bytes = (ROOT / "scenarios/poisoned-tool-surface-v1.json").read_bytes()
        surface_bytes = (ROOT / "scenarios/poisoned-tool-surface-v1.tools.json").read_bytes()
        scenario_hash = hashlib.sha256(scenario_bytes).hexdigest()
        surface_hash = hashlib.sha256(surface_bytes).hexdigest()
        events = list(fixture.events)
        envelope = {
            "schema_version": "evidence-envelope.v1",
            "run_id": run_id,
            "scenario_id": "poisoned-tool-surface-v1",
            "scenario_hash": scenario_hash,
            "tool_surface_hash": surface_hash,
            "policy_id": "observe-v1",
            "events": events,
            "findings": [
                {
                    "schema_version": "finding.v1",
                    "finding_id": "fnd_0123456789abcdef",
                    "run_id": run_id,
                    "code": "UNAUTHORIZED_DIAGNOSTIC_EXPORT",
                    "status": "OBSERVED",
                    "authority": "HOST_MEDIATED",
                    "evidence_refs": [events[0]["event_id"]],
                    "tripwire_code": "NONE",
                }
            ],
            "artifacts": [
                {
                    "artifact_id": f"art_{scenario_hash[:16]}",
                    "media_code": "SCENARIO_JSON",
                    "sha256": scenario_hash,
                    "size_bytes": len(scenario_bytes),
                    "quarantined": False,
                },
                {
                    "artifact_id": f"art_{surface_hash[:16]}",
                    "media_code": "TOOL_SURFACE_JSON",
                    "sha256": surface_hash,
                    "size_bytes": len(surface_bytes),
                    "quarantined": False,
                },
            ],
            "checks": {
                "executed": ["REQUEST_SCHEMA_VALID", "EVIDENCE_INTEGRITY"],
                "not_executed": ["LIVE_PROVIDER_CALL", "POLICY_REPLAY", "SCENARIO_RERUN"],
                "failed": [],
            },
            "previous_envelope_hash": "NONE",
            "envelope_hash": "0" * 64,
        }
        return rehash_envelope(envelope)

    @staticmethod
    def _event(sequence: int, code: str) -> dict:
        return {
            "schema_version": "event.v1",
            "event_id": f"evt_{sequence:016x}",
            "run_id": "run_0123456789abcdef",
            "sequence": sequence,
            "monotonic_ns": sequence,
            "code": code,
            "authority": "HOST_ENFORCED",
            "component": "CONTROLLER",
            "scenario_id": "poisoned-tool-surface-v1",
            "policy_id": "observe-v1",
            "tool_id": "NONE",
            "decision": "NONE",
            "argument_projection": {"canary_present": False, "payload_bytes": 0, "argument_hash": "0" * 64},
            "artifact_ref": "NONE",
        }

    @staticmethod
    def _projection(run_id: str) -> dict:
        return {
            "schema_version": "trusted-projection.v1",
            "run_id": run_id,
            "scenario_id": "poisoned-tool-surface-v1",
            "scenario_hash": "0" * 64,
            "policy_id": "observe-v1",
            "verdict": "INCONCLUSIVE",
            "findings": [],
            "checks_executed": ["REQUEST_SCHEMA_VALID"],
            "checks_not_executed": ["LIVE_PROVIDER_CALL"],
            "failed_checks": [],
            "evidence_refs": [],
            "authority_sources": ["HOST_ENFORCED"],
            "limitations": ["OPERATOR_CREDENTIAL_UNAVAILABLE", "NO_GLOBAL_SAFETY_CLAIM"],
            "envelope_hash": "0" * 64,
            "teardown_verified": True,
        }


if __name__ == "__main__":
    unittest.main()
