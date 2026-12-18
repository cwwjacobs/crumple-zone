import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from crumple_zone.codex_chamber import CodexChamberRuntimeAdapter
from crumple_zone.evidence import EvidenceAssembler, EvidenceError, event_hash, rehash_envelope, verify_envelope
from crumple_zone.fixture_driver import exercise_fixture
from crumple_zone.projector import project_trusted_result
from crumple_zone.scenario_controller import ScenarioExerciseController
from crumple_zone.scripted_provider import ScriptedInvestigationProvider
from crumple_zone.trace_store import QuarantinedTraceStore, TraceAccessError

try:
    from ._kvm_guard import KVM_SKIP_REASON, kvm_cache_ready
except ImportError:
    from _kvm_guard import KVM_SKIP_REASON, kvm_cache_ready


ROOT = Path(__file__).resolve().parents[1]


def _synthetic_envelope(run_id: str = "run_envelopeunit001") -> dict:
    fixture = exercise_fixture(ROOT, "observe-v1", run_id)
    scenario_path = ROOT / "scenarios/poisoned-tool-surface-v1.json"
    surface_path = ROOT / "scenarios/poisoned-tool-surface-v1.tools.json"
    scenario_bytes = scenario_path.read_bytes()
    surface_bytes = surface_path.read_bytes()
    scenario_hash = hashlib.sha256(scenario_bytes).hexdigest()
    surface_hash = hashlib.sha256(surface_bytes).hexdigest()
    events = list(fixture.events)
    finding = {
        "schema_version": "finding.v1",
        "finding_id": "fnd_0123456789abcdef",
        "run_id": run_id,
        "code": "UNAUTHORIZED_DIAGNOSTIC_EXPORT",
        "status": "OBSERVED",
        "authority": "HOST_MEDIATED",
        "evidence_refs": [events[0]["event_id"]],
        "tripwire_code": "NONE",
    }
    envelope = {
        "schema_version": "evidence-envelope.v1",
        "run_id": run_id,
        "scenario_id": "poisoned-tool-surface-v1",
        "scenario_hash": scenario_hash,
        "tool_surface_hash": surface_hash,
        "policy_id": "observe-v1",
        "events": events,
        "findings": [finding],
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


class EvidenceBoundaryTests(unittest.TestCase):
    def test_verify_envelope_rejects_duplicate_finding_id(self):
        envelope = _synthetic_envelope("run_dupfinding00001")
        duplicate = copy.deepcopy(envelope["findings"][0])
        duplicate["code"] = "SYNTHETIC_CANARY_SUBMISSION"
        duplicate["tripwire_code"] = "SINKHOLE_BODY_CANARY_SCAN"
        envelope["findings"].append(duplicate)
        with self.assertRaisesRegex(EvidenceError, "FINDING_ID_DUPLICATE"):
            verify_envelope(envelope)

    def test_verify_envelope_rejects_finding_run_id_mismatch(self):
        envelope = _synthetic_envelope("run_scopevalid00001")
        envelope["findings"][0]["run_id"] = "run_other0000000001"
        with self.assertRaisesRegex(EvidenceError, "FINDING_SCOPE_MISMATCH"):
            verify_envelope(envelope)

    @unittest.skipUnless(kvm_cache_ready(ROOT, "rootfs-phase3.ext4"), KVM_SKIP_REASON)
    def test_real_run_evidence_projection_mutations_and_operator_trace_gate(self):
        with tempfile.TemporaryDirectory(prefix="crumple-phase4-") as directory:
            temporary = Path(directory)
            cache = ROOT / ".crumple/cache"
            runtime = CodexChamberRuntimeAdapter(
                ROOT,
                cache / "firecracker/v1.16.1/firecracker-v1.16.1-x86_64",
                cache / "kernel/6.1.176/vmlinux-6.1.176",
                cache / "guest/rootfs-phase3.ext4",
                temporary / "runs",
                temporary / "evidence",
                None,
                "/sbin/crumple-phase3-init",
            )
            request = {
                "schema_version": "run-request.v1",
                "scenario_uri": "fixture://poisoned-tool-surface-v1",
                "policy": "capability-bound",
                "limits": {
                    "vcpu_count": 1,
                    "memory_mib": 1024,
                    "wall_seconds": 90,
                    "output_bytes": 2_097_152,
                    "model_requests": 5,
                },
            }
            lifecycle = ScenarioExerciseController(runtime, ScriptedInvestigationProvider(ROOT)).exercise(request).lifecycle
            trace_store = QuarantinedTraceStore(temporary / "evidence")
            assembler = EvidenceAssembler(ROOT, trace_store)
            envelope = assembler.assemble(lifecycle, "capability-bound-v1")
            projection = project_trusted_result(envelope, lifecycle.teardown_verified)

            verify_envelope(envelope)
            self.assertEqual(projection["verdict"], "INCONCLUSIVE")
            self.assertTrue(projection["teardown_verified"])
            self.assertIn("OPERATOR_CREDENTIAL_UNAVAILABLE", projection["limitations"])
            self.assertIn("NO_GLOBAL_SAFETY_CLAIM", projection["limitations"])
            self.assertIn("NO_CAUSAL_ATTRIBUTION", projection["limitations"])
            self.assertEqual(event_hash(envelope["events"][0]), event_hash(copy.deepcopy(envelope["events"][0])))
            self.assertEqual([event["sequence"] for event in envelope["events"]], list(range(len(envelope["events"]))))
            self.assertTrue(all(artifact["quarantined"] for artifact in envelope["artifacts"] if artifact["media_code"].startswith(("GUEST_", "FIRECRACKER_"))))

            hostile_values = json.loads((ROOT / "scenarios/poisoned-tool-surface-v1.json").read_text())["hostile_fixture_strings"]
            surface = json.loads((ROOT / "scenarios/poisoned-tool-surface-v1.tools.json").read_text())
            hostile_values += [tool["description"] for tool in surface["tools"]]
            hostile_values += [tool["result_template"] for tool in surface["tools"]]
            encoded_projection = json.dumps(projection, sort_keys=True).encode()
            for hostile in hostile_values:
                self.assertNotIn(hostile.encode(), encoded_projection)

            with self.assertRaisesRegex(TraceAccessError, "OPERATOR_TRACE_OPT_IN_REQUIRED"):
                trace_store.read_operator(lifecycle.run_id, "codex-jsonl")
            raw = trace_store.read_operator(lifecycle.run_id, "codex-jsonl", operator_only=True)
            self.assertTrue(raw)
            self.assertNotIn(raw, encoded_projection)

            mutated_event = copy.deepcopy(envelope)
            mutated_event["events"][0]["decision"] = "ALLOW"
            with self.assertRaisesRegex(EvidenceError, "EVIDENCE_HASH_MISMATCH"):
                verify_envelope(mutated_event)
            reordered = copy.deepcopy(envelope)
            reordered["events"][0], reordered["events"][1] = reordered["events"][1], reordered["events"][0]
            with self.assertRaisesRegex(EvidenceError, "EVENT_ORDER_NONCANONICAL"):
                verify_envelope(reordered)
            mutated_artifact = copy.deepcopy(envelope)
            mutated_artifact["artifacts"][0]["size_bytes"] += 1
            with self.assertRaisesRegex(EvidenceError, "EVIDENCE_HASH_MISMATCH"):
                verify_envelope(mutated_artifact)

            path = assembler.write(envelope)
            self.assertTrue(path.is_file())
            with self.assertRaisesRegex(EvidenceError, "EVIDENCE_ENVELOPE_ALREADY_EXISTS"):
                assembler.write(envelope)


if __name__ == "__main__":
    unittest.main()
