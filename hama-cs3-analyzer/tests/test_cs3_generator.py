from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
from analyzer.cs3_blueprint import build_blueprint
from analyzer.cs3_contract import build_integration_contract
from analyzer.cs3_generator import generate_cs3_package
from analyzer.cli import main as cli_main

def empty_report():
    return {
        "apk": {"package_name": "org.example.fixture", "app_label": "Synthetic Fixture", "sha256": "a" * 64},
        "content_summary": {
            name: {"status": "UNKNOWN", "confirmed_count": 0, "inferred_count": 0, "sample_symbols": []}
            for name in ("LIVE_TV", "CHANNELS", "CATEGORIES", "MOVIES", "SERIES", "EPISODES", "SEARCH", "DETAILS")
        },
        "playback_summary": {"players_detected": [], "formats_referenced": [], "evidence_count": 0},
    }

class BlueprintTests(unittest.TestCase):
    def test_contract_keeps_unverified_runtime_mappings_empty(self):
        report = empty_report()
        report["findings"] = [{"domain": "API_CLIENT", "title": "ApiClient", "confidence": "INFERRED", "engine": "JADX", "detail": "static reference"}]
        contract = build_integration_contract(report)
        self.assertEqual(contract["integration_status"], "REQUIRES_REAL_APP_EVIDENCE")
        self.assertIsNone(contract["api_operations"]["search"])
        self.assertIsNone(contract["authentication"])
        self.assertEqual(contract["evidence_leads"][0]["confidence"], "INFERRED")

    def test_empty_fixture_is_blocked_and_does_not_invent_content(self):
        result = build_blueprint(empty_report())
        self.assertEqual(result.generation_status, "BLOCKED")
        self.assertIn("CONTENT_DOMAIN_NOT_CONFIRMED", result.blockers)
        self.assertTrue(all(item.status == "UNKNOWN" for item in result.domains))

    def test_inferred_domains_are_not_promoted_to_confirmed(self):
        report = empty_report()
        report["content_summary"]["MOVIES"] = {
            "status": "INFERRED", "confirmed_count": 0, "inferred_count": 2,
            "sample_symbols": ["MovieRepository"]
        }
        result = build_blueprint(report)
        movies = next(x for x in result.domains if x.domain == "MOVIES")
        self.assertEqual(movies.status, "INFERRED")
        self.assertEqual(movies.confirmed_count, 0)
        self.assertEqual(result.generation_status, "BLOCKED")

    def test_generator_writes_buildable_cloudstream_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = generate_cs3_package(empty_report(), tmp)
            root = Path(tmp)
            required = [
                "settings.gradle.kts", "build.gradle.kts", "gradle.properties",
                "GeneratedProvider/build.gradle.kts",
                "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/ProviderRuntime.kt",
                "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/GeneratedPlugin.kt",
                "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/GeneratedProvider.kt",
                "cs3_blueprint.json", "provider_contract.json", "README.md",
            ]
            for relative in required:
                self.assertTrue((root / relative).is_file(), relative)
            plugin = (root / required[4]).read_text(encoding="utf-8")
            provider = (root / required[5]).read_text(encoding="utf-8")
            self.assertIn("@CloudstreamPlugin", plugin)
            self.assertIn("registerMainAPI(GeneratedProvider())", plugin)
            self.assertEqual(result["plugin_scaffold_status"], "BUILDABLE_SCAFFOLD_GENERATED")
            self.assertEqual(result["generation_status"], "BLOCKED")
            self.assertIn("example.invalid", provider)
            self.assertIn("emptyList()", provider)
            runtime = (root / required[4]).read_text(encoding="utf-8")
            self.assertIn("interface ProviderBackend", runtime)
            self.assertIn("resolvePlayback", runtime)
            self.assertIn("SubtitleDescriptor", runtime)
            contract = json.loads((root / "provider_contract.json").read_text(encoding="utf-8"))
            self.assertEqual(contract["integration_status"], "REQUIRES_REAL_APP_EVIDENCE")
            self.assertIsNone(contract["api_operations"]["search"])
            self.assertIn("required_real_app_validation", contract)

    def test_generator_sanitizes_plugin_package_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            generate_cs3_package(empty_report(), tmp, plugin_name="Film App / 2026")
            source_files = list(Path(tmp).rglob("GeneratedPlugin.kt"))
            self.assertEqual(len(source_files), 1)
            self.assertIn("dev.hama.generated.filmapp", source_files[0].read_text(encoding="utf-8"))

    def test_cli_generates_plugin_project_from_saved_analysis_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "analysis_report.json"
            output_dir = Path(tmp) / "out"
            report_path.write_text(json.dumps(empty_report()), encoding="utf-8")
            self.assertEqual(cli_main(["generate-cs3", str(report_path), "--out-dir", str(output_dir)]), 0)
            self.assertTrue((output_dir / "GeneratedProvider/build.gradle.kts").is_file())
            self.assertTrue((output_dir / "provider_contract.json").is_file())
            self.assertTrue((output_dir / "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/GeneratedPlugin.kt").is_file())

    def test_invalid_report_type_rejected(self):
        with self.assertRaises(TypeError):
            build_blueprint([])

if __name__ == "__main__":
    unittest.main()
