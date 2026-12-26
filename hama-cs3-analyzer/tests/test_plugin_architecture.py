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


if __name__ == "__main__":
    unittest.main()
