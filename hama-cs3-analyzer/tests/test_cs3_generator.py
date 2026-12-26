from __future__ import annotations
import json
import tempfile
import unittest
from pathlib import Path
from analyzer.cs3_blueprint import build_blueprint
from analyzer.cs3_contract import build_integration_contract
from analyzer.cs3_generator import generate_cs3_package
from analyzer.cs3_preflight import validate_integration_contract
from analyzer.cs3_report import validate_analysis_report
from analyzer.cs3_manifest import verify_generation_manifest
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
        preflight = validate_integration_contract(contract)
        self.assertTrue(preflight["contract_valid"])
        self.assertFalse(preflight["integration_ready"])
        self.assertEqual(preflight["status"], "BLOCKED")
        self.assertIn("OPERATION_MAPPING_MISSING:search", preflight["blockers"])
        self.assertIn("PLAYBACK_ARCHITECTURE_NOT_CONFIRMED", preflight["blockers"])
        self.assertIn("PLAYBACK_CAPABILITY_NOT_CLOUDSTREAM_READY", preflight["blockers"])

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
                "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/ProviderSearchMapper.kt",
                "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/ProviderRuntimeEngine.kt",
                "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/GeneratedPlugin.kt",
                "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/GeneratedProvider.kt",
                "cs3_blueprint.json", "plugin_architecture.json", "provider_contract.json", "integration_preflight.json", "README.md",
            ]
            for relative in required:
                self.assertTrue((root / relative).is_file(), relative)
            runtime_path = root / required[4]
            engine_path = root / required[6]
            plugin_path = root / required[7]
            provider_path = root / required[8]
            runtime = runtime_path.read_text(encoding="utf-8")
            engine = engine_path.read_text(encoding="utf-8")
            plugin = plugin_path.read_text(encoding="utf-8")
            provider = provider_path.read_text(encoding="utf-8")
            self.assertIn("@CloudstreamPlugin", plugin)
            self.assertIn("registerMainAPI(GeneratedProvider())", plugin)
            architecture_source = root / "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/PluginArchitecture.kt"
            self.assertTrue(architecture_source.is_file())
            self.assertIn("PLAYBACK_LINKS", architecture_source.read_text(encoding="utf-8"))
            architecture = json.loads((root / "plugin_architecture.json").read_text(encoding="utf-8"))
            self.assertEqual(architecture["entry_point"]["registration_call"], "registerMainAPI")
            self.assertEqual(architecture["provider"]["required_hooks"]["playback"], "loadLinks")
            self.assertEqual(architecture["provider"]["runtime_status"], "BLOCKED_UNTIL_APP_SPECIFIC_EVIDENCE")
            self.assertIn("fun interface RuntimeTransport", engine)
            mapper_path = root / "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/ProviderSearchMapper.kt"
            mapper = mapper_path.read_text(encoding="utf-8")
            self.assertIn("LiveSearchResponse(", mapper)
            self.assertIn("MovieSearchResponse(", mapper)
            self.assertIn("TvSeriesSearchResponse(", mapper)
            self.assertIn('@Suppress("DEPRECATION_ERROR")', mapper)
            self.assertIn("ContentKind.EPISODE -> null", mapper)
            self.assertIn('evidenceStatus == "CONFIRMED"', engine)
            self.assertIn("baseUri.host", engine)
            self.assertIn("isSafeRelativePath(operation.path)", engine)
            self.assertIn('"%2e"', engine)
            self.assertIn('"%2f"', engine)
            self.assertIn('"%5c"', engine)
            self.assertIn("rawQuery == null", engine)
            self.assertIn("path.any { it.code < 32 }", engine)
            self.assertEqual(result["plugin_scaffold_status"], "BUILDABLE_SCAFFOLD_GENERATED")
            self.assertEqual(result["generation_status"], "BLOCKED")
            self.assertIn("example.invalid", provider)
            self.assertIn("emptyList()", provider)
            self.assertIn("private val backend: ProviderBackend? = null", provider)
            self.assertIn("backend?.search(query)", provider)
            self.assertIn("mapProviderItems(items)", provider)
            self.assertIn("override suspend fun getMainPage", provider)
            self.assertIn("activeBackend.categories()", provider)
            self.assertIn("override suspend fun load(url: String)", provider)
            self.assertIn("activeBackend.episodes(item.id)", provider)
            self.assertIn("override suspend fun loadLinks", provider)
            self.assertIn("backend?.resolvePlayback(data)", provider)
            self.assertIn("newSubtitleFile", provider)
            self.assertIn("headers = playback.headers", provider)
            self.assertIn("newHomePageResponse(request, mapProviderItems(items))", provider)
            self.assertIn("activeBackend.details(url)", provider)
            self.assertIn("newEpisode(episodeItem.id", provider)
            self.assertIn("season = episodeItem.season", provider)
            self.assertIn("episode = episodeItem.episode", provider)
            self.assertIn("headers = subtitle.headers.ifEmpty { playback.headers }", provider)
            self.assertIn("val headers: Map<String, String> = emptyMap()", runtime)
            self.assertIn("suspend fun home(): List<ProviderItem>", runtime)
            self.assertIn("suspend fun categories(): List<ProviderItem>", runtime)
            self.assertIn("suspend fun details(itemId: String): ProviderItem?", runtime)
            self.assertIn("suspend fun episodes(seriesId: String): List<ProviderItem>", runtime)
            self.assertIn("suspend fun resolvePlayback(itemId: String): PlaybackDescriptor?", runtime)
            self.assertIn("interface ProviderSessionStore", runtime)
            self.assertIn("interface ProviderAuthenticator", runtime)
            self.assertIn("interface ProviderRequestAuthorizer", runtime)
            self.assertIn("Host implementations must use platform-secure storage", runtime)
            self.assertIn("val headers: Map<String, String> = emptyMap()", runtime)
            self.assertIn("headers: Map<String, String> = emptyMap()", engine)
            self.assertIn("headers = headers.toMap()", engine)
            contract = json.loads((root / "provider_contract.json").read_text(encoding="utf-8"))
            self.assertEqual(contract["integration_status"], "REQUIRES_REAL_APP_EVIDENCE")
            self.assertIsNone(contract["api_operations"]["search"])
            self.assertIn("required_real_app_validation", contract)
            preflight = json.loads((root / "integration_preflight.json").read_text(encoding="utf-8"))
            self.assertTrue(preflight["contract_valid"])
            self.assertFalse(preflight["integration_ready"])
            self.assertEqual(result["integration_preflight_status"], "BLOCKED")
            self.assertEqual(result["release_readiness"]["status"], "SAFE_SYNTHETIC_ONLY")
            self.assertTrue(result["release_readiness"]["synthetic_scaffold_release_allowed"])
            self.assertFalse(result["release_readiness"]["real_app_integration_allowed"])
            manifest_path = root / "generation_manifest.json"
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["artifact_type"], "CLOUDSTREAM_CS3_STARTER_SCAFFOLD")
            self.assertGreaterEqual(len(manifest["files"]), 12)
            self.assertTrue(any(entry["path"] == "plugin_architecture.json" for entry in manifest["files"]))
            import hashlib
            for entry in manifest["files"]:
                artifact = root / entry["path"]
                self.assertTrue(artifact.is_file())
                self.assertEqual(hashlib.sha256(artifact.read_bytes()).hexdigest(), entry["sha256"])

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
            self.assertTrue((output_dir / "plugin_architecture.json").is_file())
            self.assertTrue((output_dir / "integration_preflight.json").is_file())
            self.assertTrue((output_dir / "generation_manifest.json").is_file())
            self.assertTrue((output_dir / "GeneratedProvider/src/main/kotlin/dev/hama/generated/syntheticfixture/GeneratedPlugin.kt").is_file())

    def test_preflight_rejects_malformed_contract(self):
        result = validate_integration_contract({"schema_version": 999})
        self.assertFalse(result["contract_valid"])
        self.assertEqual(result["status"], "INVALID_CONTRACT")
        self.assertIn("UNSUPPORTED_SCHEMA_VERSION", result["errors"])

    def test_invalid_report_type_rejected(self):
        with self.assertRaises(ValueError):
            build_blueprint([])

    def test_report_validator_rejects_malformed_nested_values(self):
        report = empty_report()
        report["content_summary"]["MOVIES"]["confirmed_count"] = True
        report["content_summary"]["SERIES"]["sample_symbols"] = "not-an-array"
        report["playback_summary"]["evidence_count"] = -1
        report["findings"] = [None]
        errors = validate_analysis_report(report)
        self.assertIn("CONTENT_COUNT_INVALID:MOVIES:confirmed_count", errors)
        self.assertIn("CONTENT_SYMBOLS_INVALID:SERIES", errors)
        self.assertIn("PLAYBACK_EVIDENCE_COUNT_INVALID", errors)
        self.assertIn("FINDINGS_ENTRY_MUST_BE_OBJECT", errors)

    def test_generator_rejects_malformed_report_before_writing_outputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            malformed = empty_report()
            malformed["playback_summary"] = []
            with self.assertRaises(ValueError):
                generate_cs3_package(malformed, tmp)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_generator_rejects_overlong_plugin_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                generate_cs3_package(empty_report(), tmp, plugin_name="x" * 121)

    def test_manifest_verifier_accepts_intact_generated_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = generate_cs3_package(empty_report(), tmp)
            checked = verify_generation_manifest(result["manifest_path"])
            self.assertTrue(checked["valid"])
            self.assertEqual(checked["status"], "VERIFIED")
            self.assertGreaterEqual(checked["verified_files"], 10)
            self.assertEqual(cli_main(["verify-cs3", result["manifest_path"]]), 0)

    def test_manifest_verifier_detects_modified_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = generate_cs3_package(empty_report(), tmp)
            target = Path(tmp) / "README.md"
            target.write_text(target.read_text(encoding="utf-8") + "tampered\\n", encoding="utf-8")
            checked = verify_generation_manifest(result["manifest_path"])
            self.assertFalse(checked["valid"])
            self.assertTrue(any("README.md" in x and ("MISMATCH" in x) for x in checked["errors"]))

    def test_manifest_verifier_rejects_path_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = {
                "schema_version": 1,
                "generator": "HAMA CS3 Smart Generator",
                "artifact_type": "CLOUDSTREAM_CS3_STARTER_SCAFFOLD",
                "files": [{"path": "../outside", "size_bytes": 0, "sha256": "0" * 64}],
            }
            manifest = root / "generation_manifest.json"
            manifest.write_text(json.dumps(payload), encoding="utf-8")
            checked = verify_generation_manifest(manifest)
            self.assertFalse(checked["valid"])
            self.assertIn("MANIFEST_PATH_ESCAPES_ROOT:0", checked["errors"])

if __name__ == "__main__":
    unittest.main()
