import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from analyzer.artifact_detection import describe_artifact
from analyzer.cs3_generator import generate_cs3_package
from analyzer.cs3_manifest import verify_generation_manifest
from analyzer.universal_analysis import (ArtifactKind, CanonicalFinding, Evidence, EvidenceConfidence, EvidenceKind)
from analyzer.universal_orchestrator import UniversalAnalysisOrchestrator, universal_report_to_generator_input

class ExplicitFixtureAdapter:
    name = "fixture.explicit-network"
    api_version = 1
    def supports(self, artifact): return artifact.kind is ArtifactKind.UNKNOWN
    def analyze(self, artifact):
        return [CanonicalFinding("catalog.search", "search", "https", "GET", "/v1/search",
            (Evidence("fixture-capture", "request:fixture-1", EvidenceConfidence.CONFIRMED, kind=EvidenceKind.NETWORK_REQUEST),),
            {"cs3_domain": "SEARCH", "protocol_family": "rest"})]

class EndToEndMatrixTests(unittest.TestCase):
    def verify_generated(self, report, output):
        generator_input = universal_report_to_generator_input(report)
        result = generate_cs3_package(generator_input, output)
        self.assertTrue((Path(output) / "provider_contract.json").is_file())
        checked = verify_generation_manifest(result["manifest_path"])
        self.assertTrue(checked["valid"], checked["errors"])
        self.assertFalse(result["integration_preflight_status"] == "READY")
        return result

    def test_web_source_to_report_contract_backend_plan_and_generated_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "web"
            (root / "src").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"matrix-web"}', encoding="utf-8")
            (root / "src" / "app.js").write_text('fetch("https://api.example.test/v1/search?token=do-not-copy");\n', encoding="utf-8")
            report = UniversalAnalysisOrchestrator().analyze(root)
            self.assertEqual("WEB_BUNDLE", report["artifact"]["kind"])
            self.assertEqual(1, len(report["findings"]))
            self.assertEqual([], report["runtime_plans"])
            self.assertFalse(any(plan["execution_enabled"] for plan in report["backend_plans"]))
            self.assertNotIn("do-not-copy", json.dumps(report))
            result = self.verify_generated(report, Path(tmp) / "generated-web")
            self.assertEqual("BLOCKED", result["generation_status"])

    def test_har_to_correlated_exchange_and_generated_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            har = Path(tmp) / "fixture.har"
            har.write_text(json.dumps({"log": {"entries": [{
                "request": {"method": "GET", "url": "https://api.example.test/v1/items/123456?token=private", "headers": [{"name": "Authorization", "value": "secret"}]},
                "response": {"status": 200, "content": {"text": "private-body"}}
            }]}}), encoding="utf-8")
            report = UniversalAnalysisOrchestrator().analyze(har)
            self.assertEqual("NETWORK_CAPTURE", report["artifact"]["kind"])
            self.assertEqual("MATCHED", report["exchanges"][0]["correlation_status"])
            self.assertEqual("INFERRED", report["exchanges"][0]["requests"][0]["confidence"])
            self.assertFalse(report["exchanges"][0]["runtime_authorized"])
            serialized = json.dumps(report)
            for secret in ("private", "secret", "private-body"): self.assertNotIn(secret, serialized)
            self.verify_generated(report, Path(tmp) / "generated-har")

    def test_custom_analyzer_extension_flows_through_core_without_core_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "opaque.fixture"
            artifact.write_bytes(b"opaque synthetic fixture")
            report = UniversalAnalysisOrchestrator(adapters=[ExplicitFixtureAdapter()]).analyze(artifact)
            self.assertEqual("UNKNOWN", report["artifact"]["kind"])
            self.assertEqual("EVIDENCE_BACKED_CANDIDATE", report["operation_contracts"][0]["status"])
            self.assertEqual("backend.rest.http", report["backend_plans"][0]["adapter"])
            self.assertEqual("REQUIRES_REAL_APP_VALIDATION", report["backend_plans"][0]["integration_state"])
            self.assertFalse(report["backend_plans"][0]["execution_enabled"])
            self.assertEqual(0, report["runtime_plans"][0]["network_requests_performed"])
            self.verify_generated(report, Path(tmp) / "generated-custom")

    def test_jvm_archive_endpoint_strings_remain_inferred_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "fixture.jar"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("com/example/Api.class", b"\x00https://api.example.test/v2/catalog\x00")
            report = UniversalAnalysisOrchestrator().analyze(archive)
            self.assertEqual("JVM_ARCHIVE", report["artifact"]["kind"])
            self.assertEqual("INFERRED", report["findings"][0]["evidence"][0]["confidence"] )
            self.assertEqual([], report["runtime_plans"])
            self.assertFalse(any(plan["execution_enabled"] for plan in report["backend_plans"]))
            self.verify_generated(report, Path(tmp) / "generated-archive")

    def test_unknown_artifact_without_extension_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            artifact = Path(tmp) / "opaque.bin"
            artifact.write_bytes(b"unknown")
            self.assertEqual(ArtifactKind.UNKNOWN, describe_artifact(artifact).kind)
            with self.assertRaisesRegex(ValueError, "no installed analysis adapter"):
                UniversalAnalysisOrchestrator().analyze(artifact)

if __name__ == "__main__": unittest.main()