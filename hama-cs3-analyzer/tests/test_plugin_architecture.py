from __future__ import annotations
import unittest
from analyzer.plugin_architecture import build_plugin_architecture


class PluginArchitectureTests(unittest.TestCase):
    def test_architecture_contains_cloudstream_lifecycle_and_provider_hooks(self):
        result = build_plugin_architecture({
            "apk": {"package_name": "org.example.fixture", "app_label": "Fixture"}
        })
        self.assertEqual(result["schema"], "hama.cs3.plugin-architecture/v1")
        self.assertEqual(result["entry_point"]["lifecycle_method"], "load")
        self.assertEqual(result["entry_point"]["registration_call"], "registerMainAPI")
        self.assertEqual(
            result["provider"]["required_hooks"]["playback"], "loadLinks"
        )
        self.assertEqual(
            result["provider"]["required_hooks"]["details"], "load"
        )
        self.assertEqual(result["provider"]["runtime_status"],
                         "BLOCKED_UNTIL_APP_SPECIFIC_EVIDENCE")

    def test_architecture_includes_independent_runtime_engines(self):
        result = build_plugin_architecture({})
        engine_ids = {item["id"] for item in result["engines"]}
        self.assertTrue({
            "plugin_lifecycle", "provider_operations", "content_models",
            "network_session", "playback_resolution", "dex_packager",
            "compatibility_validator",
        }.issubset(engine_ids))
        self.assertEqual(
            result["runtime_requirements"]["unknown_behavior"],
            "BLOCKED_NOT_GUESSED",
        )

    def test_architecture_does_not_embed_provider_specific_endpoints_or_secrets(self):
        result = build_plugin_architecture({})
        serialized = str(result).lower()
        self.assertNotIn("oscartv", serialized)
        self.assertNotIn("access_token_value", serialized)
        self.assertNotIn("api.example.com", serialized)


    def test_architecture_report_preserves_observed_webview_and_native_boundaries(self):
        result = build_plugin_architecture({
            "apk": {"package_name": "org.example.hybrid", "app_label": "Hybrid"},
            "findings": [
                {
                    "domain": "API_CLIENT",
                    "title": "API_CLIENT: WebView request interception",
                    "detail": "WebView request interception is implemented in this app class.",
                    "metadata": {"signal_kind": "application_architecture"},
                    "evidence": [{"symbol": "com.example.WebShell::webview_request_interception",
                                  "file_path": "sources/com/example/WebShell.java"}],
                },
                {
                    "domain": "NATIVE",
                    "title": "NATIVE: Native runtime boundary",
                    "detail": "A native library and native method boundary is present.",
                    "metadata": {"signal_kind": "application_architecture"},
                    "evidence": [{"symbol": "com.example.Crypto::native_runtime_boundary",
                                  "file_path": "sources/com/example/Crypto.java"}],
                },
            ],
        })
        self.assertTrue(result["runtime_requirements"]["webview_request_interception_detected"])
        self.assertTrue(result["runtime_requirements"]["native_runtime_boundary_detected"])
        self.assertEqual(len(result["observed_application_architecture"]), 2)
        self.assertNotIn("https://", str(result["observed_application_architecture"]))


if __name__ == "__main__":
    unittest.main()
