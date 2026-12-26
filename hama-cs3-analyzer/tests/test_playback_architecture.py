import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyzer.content_classifier import classify_signals, summarize_playback
from analyzer.engines.jadx_engine import JadxEngine, _external_media_intent_candidate
from analyzer.playback_architecture import build_playback_architecture


class ExternalPlaybackIntentCandidateTests(unittest.TestCase):
    def test_jadx_engine_emits_generic_webview_and_custom_pipeline_signals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "work"
            sources = work / "jadx_out" / "sources" / "org" / "example" / "media"
            sources.mkdir(parents=True)
            webview = sources / "MediaBridge.java"
            webview.write_text("""
                class MediaBridge extends WebViewClient {
                    public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                        return new WebResourceResponse("video/mp4", "UTF-8", stream);
                    }
                }
            """, encoding="utf-8")
            native = sources / "CustomDecoder.java"
            native.write_text("""
                class CustomDecoder {
                    MediaExtractor extractor = new MediaExtractor();
                    MediaCodec decoder = MediaCodec.createDecoderByType(mime);
                    void configure() {
                        extractor.setDataSource(uri);
                        decoder.configure(format, surface, null, 0);
                        Surface surface = holder.getSurface();
                    }
                }
            """, encoding="utf-8")

            def fake_run(command, *, timeout_seconds):
                return (0, "", "", 5)

            engine = JadxEngine()
            with patch("analyzer.engines.jadx_engine.find_binary", return_value="jadx"), \
                 patch("analyzer.engines.jadx_engine.run_bounded", side_effect=fake_run), \
                 patch.object(engine, "detect_version", return_value="synthetic-jadx"):
                output = engine.analyze(
                    root / "synthetic.apk",
                    work,
                    target_packages=[
                        "org.example.media.MediaBridge",
                        "org.example.media.CustomDecoder",
                    ],
                )

            self.assertEqual("PASS", output.run.status.value)
            kinds = {item["kind"] for item in output.raw_signals}
            self.assertIn("webview_media_handoff_candidate", kinds)
            self.assertIn("custom_player_handoff_candidate", kinds)
            self.assertTrue(all(item["confidence"] == "INFERRED" for item in output.raw_signals
                                if item["kind"] in {
                                    "webview_media_handoff_candidate",
                                    "custom_player_handoff_candidate",
                                }))

    def test_explicit_media_view_handoff_is_a_candidate(self):
        source = """
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(Uri.parse(mediaUri), "video/*");
            context.startActivity(intent);
        """
        self.assertTrue(_external_media_intent_candidate(source))

    def test_audio_media_handoff_is_a_candidate(self):
        source = """
            Intent intent = new Intent("android.intent.action.VIEW");
            intent.setDataAndType(uri, "audio/mpeg");
            startActivity(intent);
        """
        self.assertTrue(_external_media_intent_candidate(source))

    def test_share_or_browser_intent_is_not_a_player_candidate(self):
        source = """
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setData(Uri.parse(url));
            startActivity(intent);
        """
        self.assertFalse(_external_media_intent_candidate(source))

    def test_media_mime_without_activity_handoff_is_not_a_candidate(self):
        source = 'request.setHeader("Accept", "video/mp4");'
        self.assertFalse(_external_media_intent_candidate(source))

    def test_player_library_name_alone_is_not_a_candidate(self):
        source = "String name = \"ExoPlayer\";"
        self.assertFalse(_external_media_intent_candidate(source))

    def test_custom_native_media_pipeline_requires_extractor_decoder_and_surface(self):
        from analyzer.engines.jadx_engine import _custom_media_pipeline_candidate
        source = """
            MediaExtractor extractor = new MediaExtractor();
            extractor.setDataSource(sourceUri);
            MediaCodec decoder = MediaCodec.createDecoderByType(mimeType);
            decoder.configure(format, outputSurface, null, 0);
            Surface outputSurface = holder.getSurface();
        """
        self.assertTrue(_custom_media_pipeline_candidate(source))

    def test_custom_native_pipeline_missing_decoder_is_not_a_candidate(self):
        from analyzer.engines.jadx_engine import _custom_media_pipeline_candidate
        source = """
            MediaExtractor extractor = new MediaExtractor();
            extractor.setDataSource(sourceUri);
            Surface outputSurface = holder.getSurface();
        """
        self.assertFalse(_custom_media_pipeline_candidate(source))

    def test_custom_player_candidate_flows_into_playback_architecture(self):
        raw = [{
            "engine": "JADX",
            "kind": "custom_player_handoff_candidate",
            "confidence": "INFERRED",
            "file": "sources/org/example/CustomRenderer.java",
            "line": 31,
            "symbol": "org.example.CustomRenderer::custom_media_pipeline_candidate",
            "text": "MediaExtractor, MediaCodec and Surface indicate a custom pipeline candidate.",
        }]
        findings = classify_signals(raw)
        summary = summarize_playback(findings, [])
        profile = build_playback_architecture({
            "playback_summary": summary,
            "findings": [{
                "metadata": {"signal_kind": findings[0].metadata["signal_kind"]},
                "evidence": [{
                    "file_path": findings[0].evidence[0].file_path,
                    "symbol": findings[0].evidence[0].symbol,
                    "line": findings[0].evidence[0].line,
                }],
            }],
        })
        self.assertEqual("CUSTOM_PLAYER_CANDIDATE", profile["architecture"])
        self.assertEqual("UNKNOWN", profile["cloudstream_capability"])
        self.assertEqual(31, profile["evidence_refs"][0]["line"])

    def test_webview_media_interception_requires_all_linked_signals(self):
        from analyzer.engines.jadx_engine import _webview_media_candidate
        source = """
            class MediaBridge extends WebViewClient {
                public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                    return new WebResourceResponse("video/mp4", "UTF-8", stream);
                }
            }
        """
        self.assertTrue(_webview_media_candidate(source))

    def test_kotlin_style_webresource_response_constructor_is_a_candidate(self):
        from analyzer.engines.jadx_engine import _webview_media_candidate
        source = """
            class MediaBridge : WebViewClient() {
                override fun shouldInterceptRequest(view: WebView, request: WebResourceRequest): WebResourceResponse {
                    return WebResourceResponse("video/mp4", "UTF-8", stream)
                }
            }
        """
        self.assertTrue(_webview_media_candidate(source))

    def test_webview_without_media_interception_is_not_a_candidate(self):
        from analyzer.engines.jadx_engine import _webview_media_candidate
        source = """
            WebView web = new WebView(context);
            web.loadUrl(pageUrl);
        """
        self.assertFalse(_webview_media_candidate(source))

    def test_media_mime_without_webresource_response_is_not_a_candidate(self):
        from analyzer.engines.jadx_engine import _webview_media_candidate
        source = """
            class Page extends WebViewClient {
                public boolean shouldInterceptRequest(WebView view, WebResourceRequest request) { return false; }
                String mime = "video/mp4";
            }
        """
        self.assertFalse(_webview_media_candidate(source))

    def test_webview_candidate_survives_classification_and_playback_summary(self):
        raw = [{
            "engine": "JADX",
            "kind": "webview_media_handoff_candidate",
            "confidence": "INFERRED",
            "file": "sources/app/MediaBridge.java",
            "line": 27,
            "symbol": "MediaBridge::webview_media_interception_candidate",
            "text": "WebViewClient interception constructs WebResourceResponse for video/mp4.",
        }]
        findings = classify_signals(raw)
        self.assertEqual(1, len(findings))
        self.assertEqual("webview_media_handoff_candidate", findings[0].metadata["signal_kind"])
        summary = summarize_playback(findings, [])
        self.assertEqual(1, len(summary["webview_media_candidates"]))
        self.assertEqual(27, summary["webview_media_candidates"][0]["evidence_refs"][0]["line"])
        profile = build_playback_architecture({
            "playback_summary": summary,
            "findings": [{
                "metadata": {"signal_kind": findings[0].metadata["signal_kind"]},
                "evidence": [{
                    "file_path": findings[0].evidence[0].file_path,
                    "symbol": findings[0].evidence[0].symbol,
                    "line": findings[0].evidence[0].line,
                }],
            }],
        })
        self.assertEqual("WEBVIEW_MEDIA_CANDIDATE", profile["architecture"])
        self.assertEqual("UNKNOWN", profile["cloudstream_capability"])


class PlaybackArchitectureProfileTests(unittest.TestCase):
    def test_custom_player_summary_alone_reaches_architecture_profile(self):
        result = build_playback_architecture({
            "playback_summary": {
                "players_detected": [],
                "external_handoff_candidates": [],
                "webview_media_candidates": [],
                "custom_player_candidates": [{
                    "status": "INFERRED",
                    "evidence_refs": [{
                        "file": "sources/org/example/CustomRenderer.java",
                        "symbol": "CustomRenderer::custom_media_pipeline_candidate",
                        "line": 31,
                    }],
                }],
            },
            "findings": [],
        })
        self.assertEqual("CUSTOM_PLAYER_CANDIDATE", result["architecture"])
        self.assertEqual("UNKNOWN", result["cloudstream_capability"])
        self.assertEqual(31, result["evidence_refs"][0]["line"])

    def test_webview_summary_alone_reaches_architecture_profile(self):
        result = build_playback_architecture({
            "playback_summary": {
                "players_detected": [],
                "external_handoff_candidates": [],
                "webview_media_candidates": [{
                    "status": "INFERRED",
                    "evidence_refs": [{
                        "file": "sources/app/MediaBridge.java",
                        "symbol": "MediaBridge::webview_media_interception_candidate",
                        "line": 27,
                    }],
                }],
            },
            "findings": [],
        })
        self.assertEqual("WEBVIEW_MEDIA_CANDIDATE", result["architecture"])
        self.assertEqual("UNKNOWN", result["cloudstream_capability"])
        self.assertEqual(1, len(result["evidence_refs"]))
        self.assertEqual(27, result["evidence_refs"][0]["line"])

    def test_external_handoff_is_only_a_candidate_and_capability_stays_unknown(self):
        result = build_playback_architecture({
            "playback_summary": {
                "players_detected": [],
                "external_handoff_candidates": [{
                    "status": "INFERRED",
                    "evidence_refs": [{"file": "sources/app/Player.kt", "symbol": "Player::handoff", "line": 42}],
                }],
            },
            "findings": [],
        })
        self.assertEqual("EXTERNAL_INTENT_CANDIDATE", result["architecture"])
        self.assertEqual("INFERRED", result["confidence"])
        self.assertEqual("UNKNOWN", result["cloudstream_capability"])
        self.assertTrue(result["strategy_status"].startswith("BLOCKED"))
        self.assertEqual(42, result["evidence_refs"][0]["line"])

    def test_embedded_library_alone_does_not_confirm_playback(self):
        result = build_playback_architecture({
            "playback_summary": {"players_detected": ["AndroidX Media3"], "external_handoff_candidates": []},
            "findings": [],
        })
        self.assertEqual("EMBEDDED_LIBRARY_INDICATED", result["architecture"])
        self.assertEqual("UNKNOWN", result["cloudstream_capability"])

    def test_multiple_candidates_are_reported_without_selecting_a_strategy(self):
        result = build_playback_architecture({
            "playback_summary": {
                "players_detected": ["ExoPlayer2"],
                "external_handoff_candidates": [{"status": "INFERRED", "evidence_refs": []}],
            },
            "findings": [],
        })
        self.assertEqual("MULTIPLE_CANDIDATES", result["architecture"])
        self.assertEqual(2, len(result["observed_candidates"]))
        self.assertEqual("BLOCKED_UNTIL_PLAYBACK_DATA_FLOW_IS_CONFIRMED", result["strategy_status"])

    def test_unrelated_intent_or_empty_report_stays_unknown(self):
        result = build_playback_architecture({
            "playback_summary": {"players_detected": [], "external_handoff_candidates": []},
            "findings": [{
                "title": "Share intent",
                "detail": "ACTION_SEND text/plain",
                "metadata": {"signal_kind": "navigation"},
                "evidence": [],
            }],
        })
        self.assertEqual("UNKNOWN", result["architecture"])
        self.assertEqual("UNKNOWN", result["confidence"])
        self.assertEqual("UNKNOWN", result["cloudstream_capability"])



if __name__ == "__main__":
    unittest.main()
