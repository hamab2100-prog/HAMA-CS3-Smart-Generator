"""Regression tests for precise APK archive media-hint matching."""
from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path

from analyzer.engines.zip_engine import ZipAnalyzerEngine


class ZipMediaHintTests(unittest.TestCase):
    def test_dexopt_baseline_profile_is_not_misclassified_as_media(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = root / "fixture.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("assets/dexopt/baseline.prof", b"profile")
                archive.writestr("assets/dexopt/baseline.profm", b"profile-meta")
            result = ZipAnalyzerEngine().analyze(apk, root)
            media = [item["file"] for item in result.raw_signals if item.get("kind") == "media_hint"]
            self.assertEqual(media, [])

    def test_explicit_media_archive_names_remain_hints(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            apk = root / "fixture.apk"
            with zipfile.ZipFile(apk, "w") as archive:
                archive.writestr("assets/player/config.json", b"{}")
                archive.writestr("lib/arm64-v8a/libvlc.so", b"native")
            result = ZipAnalyzerEngine().analyze(apk, root)
            media = {item["file"] for item in result.raw_signals if item.get("kind") == "media_hint"}
            self.assertIn("assets/player/config.json", media)
            self.assertIn("lib/arm64-v8a/libvlc.so", media)


if __name__ == "__main__":
    unittest.main()
