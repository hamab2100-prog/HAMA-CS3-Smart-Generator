import unittest

from analyzer.android_architecture import build_android_architecture_profile


class AndroidArchitectureProfileTests(unittest.TestCase):
    def test_native_android_profile_is_inferred_from_explicit_static_signals(self):
        profile = build_android_architecture_profile({
            "apk": {
                "activities": ["example.MainActivity"],
                "services": [],
                "receivers": ["example.BootReceiver"],
                "providers": [],
                "native_abis": ["arm64-v8a"],
                "libraries": ["androidx.appcompat", "androidx.recyclerview"],
            },
            "findings": [{
                "domain": "API_CLIENT",
                "title": "HTTP client library",
                "detail": "OkHttp client reference detected",
                "engine": "JADX",
                "evidence": [{"engine": "JADX"}],
            }, {
                "domain": "LOCAL_DATABASE",
                "title": "Room database reference",
                "detail": "RoomDatabase symbol",
                "engine": "ANDROGUARD",
                "evidence": [{"engine": "ANDROGUARD"}],
            }],
        })
        self.assertEqual("NATIVE_ANDROID_UI_INDICATED", profile["presentation_model"]["status"])
        self.assertEqual("NETWORK_LAYER_REFERENCES_FOUND", profile["network_layer"]["status"])
        self.assertEqual("LOCAL_PERSISTENCE_REFERENCES_FOUND", profile["persistence_layer"]["status"])
        self.assertEqual(1, profile["application_structure"]["activity_count"])
        self.assertEqual("STATIC_ONLY", profile["analysis_boundary"])

    def test_webview_and_native_signals_are_reported_as_hybrid_candidate(self):
        profile = build_android_architecture_profile({
            "apk": {"activities": ["A"], "libraries": ["androidx.appcompat", "android.webkit.WebView"]},
            "findings": [],
        })
        self.assertEqual(
            "HYBRID_OR_WEBVIEW_INDICATED",
            profile["presentation_model"]["status"],
        )
        self.assertEqual("UNKNOWN", profile["playback_integration"]["status"])

    def test_missing_evidence_stays_unknown_and_no_secrets_are_emitted(self):
        profile = build_android_architecture_profile({
            "apk": {"activities": [], "libraries": []},
            "findings": [{
                "domain": "UNKNOWN",
                "title": "Authorization",
                "detail": "Bearer super-secret-token",
                "evidence": [],
            }],
        })
        self.assertEqual("UNKNOWN", profile["presentation_model"]["status"])
        self.assertEqual("UNKNOWN", profile["network_layer"]["status"])
        self.assertNotIn("super-secret-token", repr(profile))
        self.assertEqual("UNKNOWN", profile["playback_integration"]["status"])


if __name__ == "__main__":
    unittest.main()
