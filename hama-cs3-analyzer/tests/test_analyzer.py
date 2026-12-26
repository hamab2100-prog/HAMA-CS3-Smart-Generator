"""Real unit & integration tests for the Phase C Adaptive APK Analyzer."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Dict, List, Optional

from analyzer.cache import SmartCache
from analyzer.content_classifier import classify_signals, summarize_content_domains, summarize_playback
from analyzer.content_classifier import _is_application_code_signal
from analyzer.engines.base import AnalyzerEngine, EngineOutput
from analyzer.engines.zip_engine import ZipAnalyzerEngine, _has_apk_signing_block
from analyzer.engines.jadx_engine import _prioritize_application_sources
from analyzer.envelope import (
    DEFAULT_CHUNK_SIZE,
    EnvelopeError,
    EnvelopeHeader,
    HARD_POLICY_MAX_DEK_SIZE,
    MAX_TOTAL_CHUNKS,
    MIN_ZIP_EOCD_BYTES,
    build_aad_header,
    build_chunk_aad,
    build_chunk_nonce,
    build_hkdf_salt,
    compute_header_sha256,
    validate_header,
    validate_upload_id,
)
from analyzer.models import ContentDomain, EngineRun, EngineStatus
from analyzer.orchestrator import AdaptiveApkOrchestrator
from analyzer.redactor import REDACTED, redact_object, redact_text
from analyzer.relationship_mapper import build_relationships
from analyzer.report_renderer import render_html_report, write_json_report


def _build_synthetic_apk(path: Path, *, with_dex: bool = True, with_media_hints: bool = True) -> Path:
    """Create a minimal synthetic ZIP/APK structure strictly for testing (NOT a real app)."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00dummy-manifest")
        zf.writestr("resources.arsc", b"dummy-arsc")
        if with_dex:
            zf.writestr("classes.dex", b"dex\n035\x00synthetic-test-only")
            zf.writestr("classes2.dex", b"dex\n035\x00synthetic-test-only-2")
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELFsynthetic")
        zf.writestr("META-INF/TEST.RSA", b"synthetic-sig")
        zf.writestr("META-INF/TEST.SF", b"synthetic-signature-file")
        zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
        if with_media_hints:
            zf.writestr("assets/exo_player_config.json", b"{}")
    return path


class _MockEngine(AnalyzerEngine):
    def __init__(self, name: str, stage: str, status: EngineStatus, signals=None, pkgs=None, meta=None):
        self.name = name
        self.stage = stage
        self._status = status
        self._signals = signals or []
        self._pkgs = pkgs or []
        self._meta = meta or {}
        self.calls = 0

    def detect_version(self) -> Optional[str]:
        return None if self._status == EngineStatus.UNAVAILABLE else "mock-1.0"

    def analyze(
        self,
        apk_path: Path,
        work_dir: Path,
        *,
        timeout_seconds: int = 180,
        target_packages: Optional[List[str]] = None,
    ) -> EngineOutput:
        self.calls += 1
        if self._status == EngineStatus.UNAVAILABLE:
            return self.unavailable_output("Mock engine intentionally unavailable")
        return EngineOutput(
            run=EngineRun(
                engine=self.name,
                version=self.detect_version(),
                status=self._status,
                stage=self.stage,
                elapsed_ms=5,
                reason="Mock failure" if self._status == EngineStatus.FAIL else None,
            ),
            metadata_updates=self._meta,
            raw_signals=self._signals,
            discovered_packages=self._pkgs,
        )


class PhaseCAnalyzerTests(unittest.TestCase):

    def test_generic_application_package_is_not_filtered_as_a_dependency(self) -> None:
        self.assertTrue(_is_application_code_signal({
            "file": "sources/org/example/streamer/HomeRepository.java"
        }))
        self.assertTrue(_is_application_code_signal({
            "file": "smali_classes2/org/example/streamer/Player.smali"
        }))

    def test_known_dependency_namespaces_remain_excluded(self) -> None:
        for path in (
            "sources/androidx/media3/exoplayer/ExoPlayerImpl.java",
            "sources/com/google/gson/Gson.java",
            "sources/kotlin/collections/CollectionsKt.java",
            "smali_classes2/okhttp3/OkHttpClient.smali",
        ):
            with self.subTest(path=path):
                self.assertFalse(_is_application_code_signal({"file": path}))


    def test_jadx_source_prioritization_uses_discovered_package_not_fixed_vendor(self) -> None:
        root = self.tmp / "sources"
        app = root / "org" / "example" / "player" / "HomeActivity.java"
        app.parent.mkdir(parents=True)
        app.write_text("class HomeActivity {}", encoding="utf-8")
        dependency = root / "com" / "google" / "android" / "Library.java"
        dependency.parent.mkdir(parents=True)
        dependency.write_text("class Library {}", encoding="utf-8")
        result = _prioritize_application_sources(
            [dependency, app], root, ["org.example.player.HomeActivity"]
        )
        self.assertEqual([app], result)

    def test_jadx_source_prioritization_falls_back_without_guessed_package(self) -> None:
        root = self.tmp / "sources"
        app = root / "org" / "example" / "HomeActivity.java"
        app.parent.mkdir(parents=True)
        app.write_text("class HomeActivity {}", encoding="utf-8")
        dependency = root / "com" / "vendor" / "Library.java"
        dependency.parent.mkdir(parents=True)
        dependency.write_text("class Library {}", encoding="utf-8")
        result = _prioritize_application_sources([dependency, app], root, [])
        self.assertEqual(sorted([app, dependency]), result)

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="hama_cs3_test_"))

    def tearDown(self) -> None:
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_zip_engine_accepts_valid_tiny_apk_under_10kb(self) -> None:
        apk = _build_synthetic_apk(self.tmp / "tiny.apk")
        self.assertLess(apk.stat().st_size, 10 * 1024)
        self.assertGreaterEqual(apk.stat().st_size, MIN_ZIP_EOCD_BYTES)

        out = ZipAnalyzerEngine().analyze(apk, self.tmp)
        self.assertEqual(out.run.status, EngineStatus.PASS)
        self.assertEqual(out.metadata_updates["dex_count"], 2)
        self.assertTrue(out.metadata_updates["has_manifest"])
        self.assertTrue(out.metadata_updates["is_signed"])
        self.assertTrue(out.run.stats["v1_signature_detected"])
        self.assertFalse(out.run.stats["v2_v3_signing_block_detected"])
        self.assertEqual(out.metadata_updates["native_abis"], ["arm64-v8a"])

    def test_zip_engine_enforces_configured_maximum_size(self) -> None:
        apk = _build_synthetic_apk(self.tmp / "oversize.apk")
        engine = ZipAnalyzerEngine(max_file_size_bytes=apk.stat().st_size - 1)
        out = engine.analyze(apk, self.tmp)
        self.assertEqual(out.run.status, EngineStatus.FAIL)
        self.assertIn("exceeds configured limit", out.run.reason or "")

    def test_apk_v2_v3_signing_block_structure_is_detected(self) -> None:
        import struct

        block_size = 32
        signing_block = struct.pack("<Q", block_size) + (b"PAIRDATA") + struct.pack("<Q", block_size) + b"APK Sig Block 42"
        apk = self.tmp / "signed-block.bin"
        apk.write_bytes(signing_block + b"CENTRAL-DIRECTORY")
        self.assertTrue(_has_apk_signing_block(apk, len(signing_block)))
        self.assertFalse(_has_apk_signing_block(apk, len(signing_block) + 1))

    def test_zip_engine_rejects_under_22_bytes_and_non_zip(self) -> None:
        too_small = self.tmp / "empty.apk"
        too_small.write_bytes(b"PK\x03\x04tiny")
        out1 = ZipAnalyzerEngine().analyze(too_small, self.tmp)
        self.assertEqual(out1.run.status, EngineStatus.FAIL)
        self.assertIn("22 bytes", out1.run.reason or "")

        bad_magic = self.tmp / "notzip.apk"
        bad_magic.write_bytes(b"X" * 100)
        out2 = ZipAnalyzerEngine().analyze(bad_magic, self.tmp)
        self.assertEqual(out2.run.status, EngineStatus.FAIL)
        self.assertIn("PK", out2.run.reason or "")

    def test_redactor_strips_secrets_and_signed_urls(self) -> None:
        raw = (
            "Authorization: Bearer superSecretToken123 "
            "api_key=myKey999 "
            "password='myPassword!' "
            "https://example.invalid/file?X-Amz-Signature=deadbeef&foo=1"
        )
        cleaned = redact_text(raw)
        self.assertNotIn("superSecretToken123", cleaned)
        self.assertNotIn("myKey999", cleaned)
        self.assertNotIn("myPassword!", cleaned)
        self.assertNotIn("deadbeef", cleaned)
        self.assertIn(REDACTED, cleaned)

        obj = redact_object({"dek": "raw-secret", "nested": {"api_key": "abc"}})
        self.assertEqual(obj["dek"], REDACTED)
        self.assertEqual(obj["nested"]["api_key"], REDACTED)

    def test_envelope_validation_enforces_phase_b_rules(self) -> None:
        job_id = "11111111-2222-4333-8444-555555555555"
        with self.assertRaises(EnvelopeError):
            validate_upload_id("")
        with self.assertRaises(EnvelopeError):
            validate_upload_id("bad id with spaces")
        with self.assertRaises(EnvelopeError):
            validate_upload_id("a" * 129)

        salt1 = build_hkdf_salt(job_id, "upload-abc")
        salt2 = build_hkdf_salt(job_id, "upload-abd")
        self.assertEqual(len(salt1), 32)
        self.assertNotEqual(salt1, salt2)

        header = EnvelopeHeader(
            job_id=job_id,
            enc_object_key="tmp/11111111/input.apk.enc",
            upload_id="upload-abc-001",
            nonce_prefix=b"\x01" * 8,
            chunk_size=DEFAULT_CHUNK_SIZE,
            total_plaintext_size=128,  # valid tiny APK >= 22 bytes
            total_chunks=1,
        )
        validate_header(header)
        aad_hdr = build_aad_header(header)
        hdr_hash = compute_header_sha256(aad_hdr)
        aad_chunk = build_chunk_aad(hdr_hash, 0, 128, True)
        self.assertTrue(aad_hdr.startswith(b"HAMA-CS3-HDR-V1"))
        self.assertTrue(aad_chunk.startswith(b"HAMA-CS3-CHUNK-V1"))
        self.assertEqual(len(build_chunk_nonce(header.nonce_prefix, 0)), 12)

        with self.assertRaises(EnvelopeError):
            validate_header(
                EnvelopeHeader(
                    job_id=job_id,
                    enc_object_key="tmp/x/input.apk.enc",
                    upload_id="u1",
                    nonce_prefix=b"\x02" * 8,
                    chunk_size=DEFAULT_CHUNK_SIZE,
                    total_plaintext_size=HARD_POLICY_MAX_DEK_SIZE + 1,
                    total_chunks=MAX_TOTAL_CHUNKS + 1,
                ),
                max_allowed_size=HARD_POLICY_MAX_DEK_SIZE * 2,
            )

    def test_orchestrator_real_env_honestly_reports_external_engine_outcomes(self) -> None:
        apk = _build_synthetic_apk(self.tmp / "sample.apk")
        orch = AdaptiveApkOrchestrator()
        report = orch.analyze(apk, job_id="11111111-2222-4333-8444-555555555555")

        statuses = {r.engine: r.status for r in report.engine_runs}
        self.assertEqual(statuses["ZIP_ANALYZER"], EngineStatus.PASS)

        # This fixture deliberately contains a malformed binary manifest. An installed
        # engine may correctly report FAIL while parsing it; only a missing executable
        # must be reported as UNAVAILABLE. Never require CI-installed tools to be absent.
        for ext in ("AAPT2", "ANDROGUARD", "APKTOOL", "JADX"):
            engine = orch.engines[ext]
            if engine.detect_version() is None:
                self.assertEqual(statuses[ext], EngineStatus.UNAVAILABLE, ext)
            else:
                self.assertIn(statuses[ext], (EngineStatus.PASS, EngineStatus.FAIL), ext)

        self.assertGreater(report.coverage.coverage_pct, 0.0)
        self.assertLessEqual(report.coverage.coverage_pct, 100.0)

        json_out = self.tmp / "report.json"
        write_json_report(report, json_out)
        parsed = json.loads(json_out.read_text(encoding="utf-8"))
        self.assertEqual(parsed["apk"]["dex_count"], 2)
        html_doc = render_html_report(report)
        self.assertIn("HAMA CS3 Smart Generator", html_doc)

    def test_orchestrator_skips_jadx_when_no_dex_and_logs_fallback(self) -> None:
        apk = _build_synthetic_apk(self.tmp / "nodex.apk", with_dex=False)
        engines: Dict[str, AnalyzerEngine] = {
            "ZIP_ANALYZER": ZipAnalyzerEngine(),
            "AAPT2": _MockEngine("AAPT2", "A_INITIAL_INSPECTION", EngineStatus.FAIL),
            "ANDROGUARD": _MockEngine(
                "ANDROGUARD",
                "B_STRUCTURAL_ANALYSIS",
                EngineStatus.PASS,
                meta={"package_name": "org.test.sample", "libraries": ["ExoPlayer2"]},
                pkgs=["org.test.sample"],
                signals=[
                    {
                        "engine": "ANDROGUARD",
                        "kind": "class_name",
                        "confidence": "CONFIRMED",
                        "file": "dex:org/test/sample/LiveChannelRepo",
                        "symbol": "org.test.sample.LiveChannelRepo",
                        "text": "LiveChannel repository discovered.",
                    }
                ],
            ),
            "APKTOOL": _MockEngine("APKTOOL", "B_STRUCTURAL_ANALYSIS", EngineStatus.UNAVAILABLE),
            "JADX": _MockEngine("JADX", "C_TARGETED_DECOMPILATION", EngineStatus.PASS),
        }
        cache = SmartCache(self.tmp / "cache")
        orch = AdaptiveApkOrchestrator(cache=cache, engines=engines)
        report = orch.analyze(apk)

        by_name = {r.engine: r for r in report.engine_runs}
        self.assertEqual(by_name["AAPT2"].fallback_used, "ANDROGUARD")
        self.assertEqual(by_name["JADX"].status, EngineStatus.SKIPPED)
        self.assertEqual(report.content_summary["LIVE_TV"]["status"], "INFERRED")
        self.assertEqual(report.content_summary["CHANNELS"]["status"], "INFERRED")
        self.assertEqual(report.content_summary["MOVIES"]["status"], "UNKNOWN")
        self.assertEqual(report.content_summary["SERIES"]["status"], "UNKNOWN")
        self.assertIn("ExoPlayer2", report.playback_summary["players_detected"])

        # Second run should hit SmartCache for ANDROGUARD without re-running it
        before_calls = engines["ANDROGUARD"].calls
        report2 = orch.analyze(apk)
        self.assertEqual(engines["ANDROGUARD"].calls, before_calls)
        by_name2 = {r.engine: r for r in report2.engine_runs}
        self.assertTrue(by_name2["ANDROGUARD"].cache_hit)

    def test_classifier_and_relationship_mapper_provenance(self) -> None:
        raw = [
            {
                "engine": "JADX",
                "kind": "jadx_symbol",
                "confidence": "CONFIRMED",
                "file": "sources/app/ApiRepo.java",
                "symbol": "app.ApiRepo::Retrofit",
                "text": "Retrofit repository api client",
            },
            {
                "engine": "JADX",
                "kind": "jadx_symbol",
                "confidence": "CONFIRMED",
                "file": "sources/app/MovieModel.java",
                "symbol": "app.MovieModel::Movie",
                "text": "Movie model dto response",
            },
            {
                "engine": "JADX",
                "kind": "jadx_symbol",
                "confidence": "CONFIRMED",
                "file": "sources/app/PlayerManager.java",
                "symbol": "app.PlayerManager::HlsMediaSource",
                "text": "HlsMediaSource m3u8 ExoPlayer",
            },
        ]
        findings = classify_signals(raw)
        domains = {f.domain for f in findings}
        self.assertIn(ContentDomain.API_CLIENT, domains)
        self.assertIn(ContentDomain.MOVIES, domains)
        self.assertIn(ContentDomain.PLAYBACK, domains)

        edges = build_relationships(findings)
        self.assertTrue(len(edges) >= 2)
        playback = summarize_playback(findings, [])
        self.assertIn("HLS_M3U8", playback["formats_referenced"])
        summary = summarize_content_domains(findings)
        self.assertEqual(summary["MOVIES"]["status"], "INFERRED")
        self.assertEqual(summary["SERIES"]["status"], "UNKNOWN")

    def test_policy_caps_across_varying_chunk_sizes(self) -> None:
        from analyzer.envelope import DEFAULT_MAX_PLAINTEXT_SIZE, MAX_CHUNK_SIZE, MIN_CHUNK_SIZE
        import math

        job_id = "11111111-2222-4333-8444-555555555555"
        # Default 250 MiB exact accepted; +1 byte rejected
        validate_header(
            EnvelopeHeader(
                job_id=job_id,
                enc_object_key="tmp/x/input.apk.enc",
                upload_id="cap-250-ok",
                nonce_prefix=b"\x01" * 8,
                chunk_size=DEFAULT_CHUNK_SIZE,
                total_plaintext_size=DEFAULT_MAX_PLAINTEXT_SIZE,
                total_chunks=math.ceil(DEFAULT_MAX_PLAINTEXT_SIZE / DEFAULT_CHUNK_SIZE),
            )
        )
        with self.assertRaises(EnvelopeError):
            validate_header(
                EnvelopeHeader(
                    job_id=job_id,
                    enc_object_key="tmp/x/input.apk.enc",
                    upload_id="cap-250-over",
                    nonce_prefix=b"\x01" * 8,
                    chunk_size=DEFAULT_CHUNK_SIZE,
                    total_plaintext_size=DEFAULT_MAX_PLAINTEXT_SIZE + 1,
                    total_chunks=math.ceil((DEFAULT_MAX_PLAINTEXT_SIZE + 1) / DEFAULT_CHUNK_SIZE),
                )
            )

        # Across 1/2/4/8 MiB chunks, 1 GiB passes and 1 GiB + 1 fails even with 2 GiB max_allowed_size
        for cs in (MIN_CHUNK_SIZE, 2 * MIN_CHUNK_SIZE, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE):
            validate_header(
                EnvelopeHeader(
                    job_id=job_id,
                    enc_object_key="tmp/x/input.apk.enc",
                    upload_id=f"cap-1g-{cs}",
                    nonce_prefix=b"\x02" * 8,
                    chunk_size=cs,
                    total_plaintext_size=HARD_POLICY_MAX_DEK_SIZE,
                    total_chunks=HARD_POLICY_MAX_DEK_SIZE // cs,
                ),
                max_allowed_size=HARD_POLICY_MAX_DEK_SIZE * 2,
            )
            with self.assertRaises(EnvelopeError):
                validate_header(
                    EnvelopeHeader(
                        job_id=job_id,
                        enc_object_key="tmp/x/input.apk.enc",
                        upload_id=f"cap-1g-over-{cs}",
                        nonce_prefix=b"\x02" * 8,
                        chunk_size=cs,
                        total_plaintext_size=HARD_POLICY_MAX_DEK_SIZE + 1,
                        total_chunks=math.ceil((HARD_POLICY_MAX_DEK_SIZE + 1) / cs),
                    ),
                    max_allowed_size=HARD_POLICY_MAX_DEK_SIZE * 2,
                )

    def test_playback_coverage_requires_playback_evidence(self) -> None:
        apk = _build_synthetic_apk(self.tmp / "no-playback.apk", with_dex=False, with_media_hints=False)
        engines: Dict[str, AnalyzerEngine] = {
            "ZIP_ANALYZER": ZipAnalyzerEngine(),
            "AAPT2": _MockEngine("AAPT2", "A_INITIAL_INSPECTION", EngineStatus.UNAVAILABLE),
            "ANDROGUARD": _MockEngine("ANDROGUARD", "B_STRUCTURAL_ANALYSIS", EngineStatus.UNAVAILABLE),
            "APKTOOL": _MockEngine("APKTOOL", "B_STRUCTURAL_ANALYSIS", EngineStatus.UNAVAILABLE),
            "JADX": _MockEngine("JADX", "C_TARGETED_DECOMPILATION", EngineStatus.UNAVAILABLE),
        }
        report = AdaptiveApkOrchestrator(engines=engines).analyze(apk)
        self.assertEqual(report.playback_summary["evidence_count"], 0)
        self.assertIn("D_PLAYBACK_ANALYSIS", report.coverage.incomplete_stages)
        self.assertNotIn("D_PLAYBACK_ANALYSIS", report.coverage.completed_stages)

    def test_orchestrator_cleans_workdir_on_engine_crash(self) -> None:
        class _CrashingEngine(AnalyzerEngine):
            name = "AAPT2"
            stage = "A_INITIAL_INSPECTION"
            last_work_dir: Optional[Path] = None

            def detect_version(self) -> Optional[str]:
                return "crash-1.0"

            def analyze(self, apk_path: Path, work_dir: Path, *, timeout_seconds: int = 180, target_packages=None):
                self.last_work_dir = work_dir
                (work_dir / "temp_marker.bin").write_bytes(b"temp")
                raise RuntimeError("Simulated engine failure")

        apk = _build_synthetic_apk(self.tmp / "crash.apk")
        crasher = _CrashingEngine()
        engines: Dict[str, AnalyzerEngine] = {
            "ZIP_ANALYZER": ZipAnalyzerEngine(),
            "AAPT2": crasher,
            "ANDROGUARD": _MockEngine("ANDROGUARD", "B_STRUCTURAL_ANALYSIS", EngineStatus.UNAVAILABLE),
            "APKTOOL": _MockEngine("APKTOOL", "B_STRUCTURAL_ANALYSIS", EngineStatus.UNAVAILABLE),
            "JADX": _MockEngine("JADX", "C_TARGETED_DECOMPILATION", EngineStatus.UNAVAILABLE),
        }
        report = AdaptiveApkOrchestrator(engines=engines).analyze(apk)
        by_name = {r.engine: r for r in report.engine_runs}
        self.assertEqual(by_name["AAPT2"].status, EngineStatus.FAIL)
        self.assertIsNotNone(crasher.last_work_dir)
        self.assertFalse(crasher.last_work_dir.exists())


if __name__ == "__main__":
    unittest.main()

