from __future__ import annotations
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from analyzer.cs3_64tv import build_64tv_package, verify_64tv_package


def report():
    return {
        "apk": {"package_name": "tv.example.general", "app_label": "General TV", "version_name": "1.0", "sha256": "a" * 64},
        "content_summary": {
            key: {"status": "UNKNOWN", "confirmed_count": 0, "inferred_count": 0}
            for key in ("CATEGORIES", "CHANNELS", "MOVIES", "SERIES", "EPISODES")
        },
        "findings": [{"domain": "API_CLIENT", "title": "Repository reference", "confidence": "INFERRED", "engine": "JADX"}],
    }


class Native64TvPackageTests(unittest.TestCase):
    def test_static_apk_evidence_generates_blocked_package_not_fake_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = build_64tv_package(report(), Path(tmp) / "General TV.cs3")
            self.assertEqual(result["generation_status"], "BLOCKED")
            self.assertTrue(result["verification"]["valid"])
            with zipfile.ZipFile(result["package"]) as zf:
                manifest = json.loads(zf.read("manifest.json"))
                catalog = json.loads(zf.read("catalog.json"))
                self.assertEqual(manifest["format"], "64tv.cs3")
                self.assertFalse(manifest["runtime_policy"]["executable_code"])
                self.assertEqual(catalog["items"]["channels"], [])
                self.assertEqual(zf.namelist().__len__(), 4)

    def test_confirmed_catalog_and_source_yield_partial_or_ready(self):
        data = report()
        data["catalog"] = {"channels": [{"id": "c1", "name": "Channel 1", "logo": "https://cdn.example.test/logo.png"}]}
        data["source_adapter"] = {"operations": [{
            "id": "channels", "capability": "CHANNELS", "connector": "REST_JSON",
            "method": "GET", "endpoint": "https://api.example.test/v1/channels",
            "evidence_status": "CONFIRMED", "auth_mode": "NONE",
        }]}
        with tempfile.TemporaryDirectory() as tmp:
            result = build_64tv_package(data, Path(tmp) / "General TV.cs3")
            self.assertEqual(result["generation_status"], "READY")
            self.assertTrue(result["verification"]["valid"])

    def test_rejects_credentials_and_unconfirmed_endpoints(self):
        data = report()
        data["source_adapter"] = {"operations": [{
            "connector": "REST_JSON", "endpoint": "https://api.example.test/v1",
            "evidence_status": "CONFIRMED", "authorization": "Bearer secret",
        }]}
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                build_64tv_package(data, Path(tmp) / "bad.cs3")

    def test_rejects_nested_credentials_in_catalog_metadata(self):
        data = report()
        data["catalog"] = {"channels": [{"id": "x", "metadata": {"auth": {"api_key": "hidden"}}}]}
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                build_64tv_package(data, Path(tmp) / "bad.cs3")

    def test_rejects_tokenized_media_url(self):
        data = report()
        data["catalog"] = {"channels": [{"id": "x", "stream_url": "https://media.example.test/live?access_token=hidden"}]}
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                build_64tv_package(data, Path(tmp) / "bad.cs3")

    def test_rejects_query_parameters_in_source_endpoint(self):
        data = report()
        data["source_adapter"] = {"operations": [{
            "connector": "REST_JSON", "endpoint": "https://api.example.test/v1?token=abc",
            "evidence_status": "CONFIRMED",
        }]}
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                build_64tv_package(data, Path(tmp) / "bad.cs3")

    def test_verifier_detects_modified_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.cs3"
            build_64tv_package(report(), path)
            with zipfile.ZipFile(path, "a") as zf:
                zf.writestr("catalog.json", "{}")
            self.assertFalse(verify_64tv_package(path)["valid"])


if __name__ == "__main__":
    unittest.main()
