import unittest

from analyzer.android_component_map import build_android_component_map


class AndroidComponentMapTests(unittest.TestCase):
    def test_component_roles_are_candidates_and_deduplicated(self):
        result = build_android_component_map({
            "apk": {
                "activities": ["sample.StartActivity", "sample.MainActivity", "sample.MainActivity"],
                "services": ["sample.SyncWorker"],
                "receivers": ["sample.BootReceiver"],
                "providers": [],
                "libraries": ["okhttp3", "androidx.room.RoomDatabase", "com.google.firebase:firebase-messaging"],
            },
            "findings": [{"domain": "API_CLIENT"}],
        })
        self.assertEqual(4, result["component_count"])
        roles = {item["name"]: item["candidate_role"] for item in result["components"]}
        self.assertEqual("STARTUP", roles["sample.StartActivity"])
        self.assertEqual("MAIN_SHELL", roles["sample.MainActivity"])
        self.assertEqual("BACKGROUND_WORK", roles["sample.SyncWorker"])
        self.assertEqual("BOOT_EVENT", roles["sample.BootReceiver"])
        self.assertTrue(all(item["confidence"] in {"INFERRED", "UNKNOWN"} for item in result["components"]))

    def test_dependency_capabilities_are_reported_without_library_names(self):
        result = build_android_component_map({
            "apk": {"libraries": ["okhttp3", "androidx.media3.exoplayer", "com.bumptech.glide"]},
            "findings": [],
        })
        capabilities = {item["capability"] for item in result["dependency_capabilities"]}
        self.assertEqual({"NETWORKING", "EMBEDDED_PLAYBACK", "IMAGE_LOADING"}, capabilities)
        self.assertNotIn("okhttp3", repr(result))

    def test_empty_or_malformed_input_is_safe_and_unknown(self):
        result = build_android_component_map({"apk": {"activities": [None, {}, 4]}, "findings": None})
        self.assertEqual(0, result["component_count"])
        self.assertEqual([], result["dependency_capabilities"])
        self.assertEqual("STATIC_ONLY", result["analysis_boundary"])


if __ __name__ == "__main__":
    unittest.main()
