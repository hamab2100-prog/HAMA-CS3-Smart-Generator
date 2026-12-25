import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from analyzer.artifact_detection import describe_artifact
from analyzer.cs3_report import validate_analysis_report
from analyzer.cs3_generator import generate_cs3_package
from analyzer.universal_analysis import (
    ArtifactKind,
    CanonicalFinding,
    Evidence,
    EvidenceConfidence,
    EvidenceKind,
)
from analyzer.universal_orchestrator import (
    UniversalAnalysisOrchestrator,
    universal_report_to_generator_input,
)
from analyzer.universal_adapters import load_installed_adapters


class WebFixtureAdapter:
    name = "fixture.web.bundle"

    def supports(self, artifact):
        return artifact.kind is ArtifactKind.WEB_BUNDLE

    def analyze(self, artifact):
        return [
            CanonicalFinding(
                capability="catalog.search",
                operation="search",
                protocol="graphql",
                method="POST",
                path_template="/graphql",
                evidence=(
                    Evidence("fixture-adapter", "src/api.js:SearchQuery",
                             EvidenceConfidence.CONFIRMED, kind=EvidenceKind.NETWORK_REQUEST),
                ),
                attributes={"title": "Search operation"},
            )
        ]


class UniversalOrchestratorTests(unittest.TestCase):
    def test_installed_entry_point_factory_is_loaded_and_validated(self):
        class PluginAdapter:
            name = "fixture.installed"
            def supports(self, artifact):
                return artifact.kind is ArtifactKind.WEB_BUNDLE
            def analyze(self, artifact):
                return []

        class EntryPoint:
            def load(self):
                return PluginAdapter

        with patch("analyzer.universal_adapters.entry_points", return_value=[EntryPoint()]):
            adapters = load_installed_adapters()
        self.assertEqual(["fixture.installed"], [item.name for item in adapters])

    def test_packaged_example_plugin_is_discovered_via_entry_points(self):
        from analyzer.universal_analysis import ArtifactDescriptor
        from pathlib import Path

        adapters = load_installed_adapters()
        plugin = next(item for item in adapters if item.name == "example.fixture-source")
        artifact = ArtifactDescriptor(
            path=Path("fixture-source"),
            kind=ArtifactKind.SOURCE_TREE,
            metadata={"fixture_plugin_demo": True},
        )
        self.assertTrue(plugin.supports(artifact))
        findings = list(plugin.analyze(artifact))
        self.assertEqual("example.discovery", findings[0].capability)
        self.assertEqual("INFERRED", findings[0].evidence[0].confidence.value)

    def test_invalid_installed_entry_point_fails_closed(self):
        class InvalidPlugin:
            name = "fixture.invalid"
            api_version = 999
            def supports(self, artifact):
                return True
            def analyze(self, artifact):
                return []

        class EntryPoint:
            def load(self):
                return InvalidPlugin

        with patch("analyzer.universal_adapters.entry_points", return_value=[EntryPoint()]):
            with self.assertRaisesRegex(ValueError, "API version"):
                load_installed_adapters()

    def test_detects_android_apk_container_from_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            apk = Path(directory) / "fixture.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("AndroidManifest.xml", b"synthetic")
                archive.writestr("classes.dex", b"dex\n035\x00synthetic")
            self.assertEqual(ArtifactKind.ANDROID_APK, describe_artifact(apk).kind)

    def test_detects_aab_apks_ipa_and_jvm_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixtures = [
                ("fixture.aab", [("base/manifest/AndroidManifest.xml", b"x")], ArtifactKind.ANDROID_AAB),
                ("fixture.apks", [("toc.pb", b"x"), ("splits/base.apk", b"x")], ArtifactKind.ANDROID_APKS),
                ("fixture.ipa", [("Payload/App.app/Info.plist", b"x")], ArtifactKind.IOS_ARCHIVE),
                ("fixture.jar", [("com/example/Main.class", b"x")], ArtifactKind.JVM_ARCHIVE),
            ]
            for filename, entries, expected in fixtures:
                artifact = root / filename
                with zipfile.ZipFile(artifact, "w") as archive:
                    for name, data in entries:
                        archive.writestr(name, data)
                self.assertEqual(expected, describe_artifact(artifact).kind, filename)

    def test_har_capture_import_redacts_sensitive_fields_and_never_confirms_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            har = Path(directory) / "fixture.har"
            payload = {
                "log": {"entries": [{
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.test/v1/users/123456?access_token=secret-query",
                        "headers": [{"name": "Authorization", "value": "Bearer secret-header"}],
                        "cookies": [{"name": "session", "value": "secret-cookie"}],
                        "postData": {"text": "secret-body"},
                    },
                    "response": {
                        "status": 200,
                        "content": {"text": "secret-response"},
                        "headers": [{"name": "Set-Cookie", "value": "secret-set-cookie"}],
                    },
                }]}
            }
            har.write_text(json.dumps(payload), encoding="utf-8")
            report = UniversalAnalysisOrchestrator().analyze(har)
            self.assertIn("network.har.import", report["adapters"])
            request = next(x for x in report["findings"] if x["capability"] == "network.request")
            response = next(x for x in report["findings"] if x["capability"] == "network.response")
            self.assertEqual("/v1/users/{redacted}", request["path_template"])
            self.assertEqual("POST", request["method"])
            self.assertEqual("INFERRED", request["evidence"][0]["confidence"])
            self.assertEqual("NETWORK_REQUEST", request["evidence"][0]["kind"])
            self.assertEqual("NETWORK_RESPONSE", response["evidence"][0]["kind"])
            self.assertEqual(200, response["attributes"]["status_code"])
            self.assertEqual(1, len(report["exchanges"]))
            self.assertEqual("MATCHED", report["exchanges"][0]["correlation_status"])
            self.assertFalse(report["exchanges"][0]["runtime_authorized"])
            serialized = json.dumps(report)
            for secret in ("secret-query", "secret-header", "secret-cookie",
                           "secret-body", "secret-response", "secret-set-cookie"):
                self.assertNotIn(secret, serialized)
            self.assertEqual([], report["runtime_plans"])

    def test_har_import_rejects_oversized_entry_sets(self):
        with tempfile.TemporaryDirectory() as directory:
            har = Path(directory) / "large.har"
            har.write_text(json.dumps({"log": {"entries": [{}] * 2001}}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "2000-entry"):
                UniversalAnalysisOrchestrator().analyze(har)

    def test_unknown_directory_is_not_assumed_to_be_a_source_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "random-folder"
            root.mkdir()
            self.assertEqual(ArtifactKind.UNKNOWN, describe_artifact(root).kind)
            (root / "pyproject.toml").write_text("[project]", encoding="utf-8")
            self.assertEqual(ArtifactKind.SOURCE_TREE, describe_artifact(root).kind)

    def test_detects_har_capture_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            har = Path(directory) / "capture.har"
            har.write_text('{"log":{"entries":[]}}', encoding="utf-8")
            artifact = describe_artifact(har)
            self.assertEqual(ArtifactKind.NETWORK_CAPTURE, artifact.kind)

    def test_detects_web_source_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "web"
            root.mkdir()
            (root / "package.json").write_text('{"name":"fixture"}', encoding="utf-8")
            self.assertEqual(ArtifactKind.WEB_BUNDLE, describe_artifact(root).kind)

    def test_builtin_web_adapter_extracts_only_inferred_static_requests(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "web"
            (root / "src").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"web-fixture"}', encoding="utf-8")
            (root / "src" / "api.js").write_text(
                'fetch("https://api.example.test/v1/search?token=do-not-copy");\\n'
                'axios.post("/graphql", { query: "query Search" });\\n',
                encoding="utf-8",
            )
            report = UniversalAnalysisOrchestrator().analyze(root)
            self.assertIn("web.source.static", report["adapters"])
            self.assertEqual(2, len(report["findings"]))
            graphql = next(item for item in report["protocol_analysis"] if item["endpoint_template"] == "/graphql")
            self.assertEqual("INFERRED_CANDIDATE", graphql["classification"])
            self.assertEqual("protocol.graphql", graphql["adapter"])
            self.assertEqual(2, len(report["operation_contracts"]))
            self.assertTrue(all(item["execution_ready"] is False for item in report["operation_contracts"]))
            self.assertTrue(all(item["status"] == "UNMAPPED" for item in report["operation_contracts"]))
            self.assertEqual(2, len(report["backend_plans"]))
            self.assertTrue(all(item["execution_enabled"] is False for item in report["backend_plans"]))
            self.assertEqual("POST", next(
                item["method"] for item in report["findings"]
                if item["path_template"] == "/graphql"
            ))
            self.assertTrue(all(
                finding["evidence"][0]["confidence"] == "INFERRED"
                for finding in report["findings"]
            ))
            self.assertTrue(all(
                "do-not-copy" not in json.dumps(finding)
                for finding in report["findings"]
            ))
            self.assertEqual([], report["runtime_plans"])

    def test_confirmed_static_evidence_is_not_a_runtime_request(self):
        class StaticConfirmedAdapter:
            name = "fixture.static-confirmed"
            def supports(self, artifact):
                return artifact.kind is ArtifactKind.WEB_BUNDLE
            def analyze(self, artifact):
                from analyzer.universal_analysis import EvidenceKind
                return [CanonicalFinding(
                    capability="catalog.search",
                    operation="search",
                    protocol="https",
                    method="GET",
                    path_template="/catalog",
                    evidence=(Evidence(
                        "static-analysis", "src/api.ts:search",
                        EvidenceConfidence.CONFIRMED,
                        kind=EvidenceKind.STATIC_SOURCE,
                    ),),
                )]

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "web"
            root.mkdir()
            (root / "package.json").write_text('{"name":"fixture"}', encoding="utf-8")
            report = UniversalAnalysisOrchestrator(
                adapters=[StaticConfirmedAdapter()]
            ).analyze(root)
            self.assertEqual([], report["runtime_plans"])
            self.assertTrue(any(
                "lacks a confirmed network-request capture" in item
                for item in report["runtime_blockers"]
            ))

    def test_web_adapter_detects_auth_and_session_references_without_copying_values(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "web"
            (root / "src").mkdir(parents=True)
            (root / "package.json").write_text('{"name":"auth-fixture"}', encoding="utf-8")
            (root / "src" / "auth.js").write_text(
                'const authorization = "Bearer sensitive-value";\n'
                'const sessionToken = "another-sensitive-value";\n',
                encoding="utf-8",
            )
            report = UniversalAnalysisOrchestrator().analyze(root)
            auth = [item for item in report["findings"] if item["capability"] == "auth.flow"]
            session = [item for item in report["findings"] if item["capability"] == "session.flow"]
            self.assertEqual(1, len(auth))
            self.assertEqual(1, len(session))
            serialized = json.dumps(report)
            self.assertNotIn("sensitive-value", serialized)
            self.assertNotIn("another-sensitive-value", serialized)
            self.assertTrue(all(
                item["evidence"][0]["kind"] == "STATIC_SOURCE"
                and item["evidence"][0]["confidence"] == "INFERRED"
                for item in auth + session
            ))

    def test_builtin_archive_adapter_extracts_inferred_endpoint_strings(self):
        with tempfile.TemporaryDirectory() as directory:
            artifact = Path(directory) / "fixture.jar"
            with zipfile.ZipFile(artifact, "w") as archive:
                archive.writestr(
                    "com/example/Api.class",
                    b"\\x00\\x01https://api.example.test/v2/catalog?key=never-copy\\x00",
                )
            report = UniversalAnalysisOrchestrator().analyze(artifact)
            self.assertIn("archive.endpoint.strings", report["adapters"])
            self.assertEqual(1, len(report["findings"]))
            finding = report["findings"][0]
            self.assertEqual("/v2/catalog", finding["path_template"])
            self.assertEqual("INFERRED", finding["evidence"][0]["confidence"])
            self.assertNotIn("never-copy", json.dumps(finding))
            self.assertEqual([], report["runtime_plans"])

    def test_generic_adapter_runs_through_orchestrator(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "web"
            root.mkdir()
            (root / "index.html").write_text("<html></html>", encoding="utf-8")
            report = UniversalAnalysisOrchestrator(adapters=[WebFixtureAdapter()]).analyze(root)
            self.assertEqual("hama.cs3.universal-analysis/v1", report["schema"])
            self.assertEqual(["fixture.web.bundle"], report["adapters"])
            self.assertEqual("graphql", report["findings"][0]["protocol"])
            self.assertEqual("NETWORK_REQUEST", report["findings"][0]["evidence"][0]["kind"])
            self.assertEqual("runtime.http", report["runtime_plans"][0]["adapter"])
            self.assertEqual(0, report["runtime_plans"][0]["network_requests_performed"])

            generator_input = universal_report_to_generator_input(report)
            self.assertEqual([], validate_analysis_report(generator_input))
            self.assertEqual("CONFIRMED", generator_input["content_summary"]["SEARCH"]["status"])
            self.assertEqual(1, generator_input["content_summary"]["SEARCH"]["confirmed_count"])
            generated = Path(directory) / "generated-cs3"
            result = generate_cs3_package(
                universal_report_to_generator_input(report), generated
            )
            self.assertTrue((generated / "provider_contract.json").is_file())
            contract = json.loads((generated / "provider_contract.json").read_text(encoding="utf-8"))
            self.assertIsNone(contract["api_operations"]["search"])
            self.assertEqual("BLOCKED", result["generation_status"])

    def test_unsupported_artifact_is_not_misreported_as_analyzed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "unknown.bin"
            path.write_bytes(b"not-an-app")
            with self.assertRaisesRegex(ValueError, "no installed analysis adapter"):
                UniversalAnalysisOrchestrator(adapters=[]).analyze(path)

    def test_universal_generator_handoff_preserves_evidence_and_never_creates_mapping(self):
        report = {
            "schema": "hama.cs3.universal-analysis/v1",
            "artifact": {"kind": "WEB_BUNDLE", "metadata": {"name": "web-fixture"}},
            "adapters": ["fixture.web.bundle"],
            "findings": [{
                "capability": "catalog.search",
                "operation": "search",
                "protocol": "graphql",
                "method": "POST",
                "path_template": "/graphql",
                "evidence": [{
                    "source": "fixture",
                    "locator": "src/api.js",
                    "confidence": "CONFIRMED",
                    "excerpt": None,
                }],
                "attributes": {"title": "Search"},
            }],
            "limitations": [],
        }
        normalized = universal_report_to_generator_input(report)
        self.assertEqual([], normalized["release_gate_context"]["runtime_plans"])
        self.assertEqual([], normalized["release_gate_context"]["backend_plans"])
        self.assertEqual([], validate_analysis_report(normalized))
        self.assertEqual("src/api.js", normalized["findings"][0]["evidence"][0]["symbol"])
        self.assertIsNone(
            __import__("analyzer.cs3_contract", fromlist=["build_integration_contract"])
            .build_integration_contract(normalized)["api_operations"]["search"]
        )


if __name__ == "__main__":
    unittest.main()
