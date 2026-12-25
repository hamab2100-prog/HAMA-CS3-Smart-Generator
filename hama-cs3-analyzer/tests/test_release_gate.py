import tempfile
import unittest
from pathlib import Path
from analyzer.cs3_generator import generate_cs3_package
from analyzer.release_gate import evaluate_release_gate


def empty_report():
    domains = ("LIVE_TV", "CHANNELS", "CATEGORIES", "MOVIES", "SERIES", "EPISODES", "SEARCH", "DETAILS")
    return {
        "apk": {"package_name": "org.example.fixture", "app_label": "Release Gate Fixture", "sha256": "a" * 64},
        "content_summary": {name: {"status": "UNKNOWN", "confirmed_count": 0, "inferred_count": 0, "sample_symbols": []} for name in domains},
        "playback_summary": {"players_detected": [], "formats_referenced": [], "evidence_count": 0},
    }

def safe_contract():
    return {"integration_status": "REQUIRES_REAL_APP_EVIDENCE",
        "api_operations": {"search": None, "playback": None}}

class ReleaseGateTests(unittest.TestCase):
    def generated_manifest(self, directory):
        result = generate_cs3_package(empty_report(), Path(directory) / "generated")
        return result["manifest_path"]
    def test_generator_reports_safe_synthetic_only_not_real_integration(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = generate_cs3_package(empty_report(), Path(tmp) / "generated")
            gate = result["release_readiness"]
            self.assertEqual("SAFE_SYNTHETIC_ONLY", gate["status"])
            self.assertTrue(gate["synthetic_scaffold_release_allowed"])
            self.assertFalse(gate["real_app_integration_allowed"])
            self.assertTrue(gate["real_app_validation_required"])
    def test_safe_universal_report_passes_only_synthetic_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self.generated_manifest(tmp)
            report = {"runtime_plans": [], "backend_plans": [], "operation_contracts": [], "exchanges": []}
            gate = evaluate_release_gate(report, manifest, safe_contract())
            self.assertEqual("SAFE_SYNTHETIC_ONLY", gate["status"])
            self.assertFalse(gate["real_app_integration_allowed"])
    def test_runtime_network_activity_blocks_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self.generated_manifest(tmp)
            report = {"runtime_plans": [{"network_requests_performed": 1}], "backend_plans": [], "operation_contracts": [], "exchanges": []}
            gate = evaluate_release_gate(report, manifest, safe_contract())
            self.assertEqual("BLOCKED", gate["status"])
            self.assertIn("RUNTIME_NETWORK_IO_DISABLED", gate["blockers"])
    def test_enabled_backend_or_executable_operation_blocks_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self.generated_manifest(tmp)
            report = {"runtime_plans": [], "backend_plans": [{"execution_enabled": True, "base_url": None, "credentials": None}],
                "operation_contracts": [{"execution_ready": True}], "exchanges": []}
            gate = evaluate_release_gate(report, manifest, safe_contract())
            self.assertIn("BACKEND_EXECUTION_DISABLED", gate["blockers"])
            self.assertIn("OPERATION_CONTRACTS_NON_EXECUTABLE", gate["blockers"])
    def test_authorized_exchange_blocks_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self.generated_manifest(tmp)
            report = {"runtime_plans": [], "backend_plans": [], "operation_contracts": [], "exchanges": [{"runtime_authorized": True}]}
            gate = evaluate_release_gate(report, manifest, safe_contract())
            self.assertIn("EXCHANGES_NOT_RUNTIME_AUTHORIZED", gate["blockers"])
    def test_filled_integration_mapping_blocks_synthetic_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = self.generated_manifest(tmp)
            contract = safe_contract()
            contract["api_operations"]["search"] = {"path": "/invented"}
            gate = evaluate_release_gate({}, manifest, contract)
            self.assertIn("REAL_APP_INTEGRATION_STILL_BLOCKED", gate["blockers"])
    def test_generator_consumes_original_universal_release_context(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = empty_report()
            report["release_gate_context"] = {"runtime_plans": [],
                "backend_plans": [{"execution_enabled": True, "base_url": None, "credentials": None}],
                "operation_contracts": [], "exchanges": []}
            result = generate_cs3_package(report, Path(tmp) / "generated")
            self.assertEqual("BLOCKED", result["release_readiness"]["status"])
            self.assertIn("BACKEND_EXECUTION_DISABLED", result["release_readiness"]["blockers"])
    def test_invalid_manifest_blocks_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "missing.json"
            gate = evaluate_release_gate({}, missing, safe_contract())
            self.assertEqual("BLOCKED", gate["status"])
            self.assertIn("GENERATION_MANIFEST_VERIFIED", gate["blockers"])

if __name__ == "__main__": unittest.main()