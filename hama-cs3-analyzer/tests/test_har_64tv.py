from __future__ import annotations
import unittest
import tempfile
from pathlib import Path
from analyzer.har_64tv import enrich_report_from_har
from analyzer.cs3_64tv import build_64tv_package


def har_entry(url, body, mime="application/json", headers=None):
    return {
        "request": {"method": "GET", "url": url, "headers": headers or []},
        "response": {"status": 200, "headers": [], "content": {"mimeType": mime, "text": body}},
    }


class Har64TvTests(unittest.TestCase):
    def test_extracts_real_catalog_records_and_confirmed_endpoint(self):
        har = {"log": {"entries": [har_entry(
            "https://api.example.test/v1/channels",
            '{"channels":[{"id":"1","name":"News","logo":"https://cdn.example.test/news.png","stream_url":"https://media.example.test/live.m3u8"}]}'
        )]}}
        report = enrich_report_from_har(har)
        self.assertEqual(report["catalog"]["channels"][0]["name"], "News")
        self.assertEqual(report["catalog"]["channels"][0]["logo"], "https://cdn.example.test/news.png")
        self.assertEqual(report["source_adapter"]["operations"][0]["evidence_status"], "CONFIRMED")
        self.assertEqual(report["source_adapter"]["operations"][0]["endpoint"], "https://api.example.test/v1/channels")

    def test_does_not_store_auth_headers_or_query_tokens(self):
        har = {"log": {"entries": [har_entry(
            "https://api.example.test/v1/channels?access_token=do-not-copy",
            '{"channels":[{"id":"1","name":"News"}]}',
            headers=[{"name":"Authorization","value":"Bearer secret"}],
        )]}}
        report = enrich_report_from_har(har)
        self.assertNotIn("secret", str(report))
        self.assertEqual(report["source_adapter"]["operations"], [])
        self.assertEqual(report["capture_summary"]["credentials_saved"], False)

    def test_requires_successful_https_response(self):
        entry = har_entry("http://api.example.test/channels", '{"channels":[{"id":"1","name":"News"}]}')
        har = {"log": {"entries": [entry]}}
        report = enrich_report_from_har(har)
        self.assertEqual(report["catalog"]["channels"], [])
        self.assertEqual(report["source_adapter"]["operations"], [])

    def test_parses_m3u_playlist_without_signed_stream_urls(self):
        body = '#EXTM3U\n#EXTINF:-1 tvg-logo="https://cdn.example.test/logo.png" group-title="News",Channel One\nhttps://media.example.test/live.m3u8'
        har = {"log": {"entries": [har_entry("https://api.example.test/list.m3u", body, "application/vnd.apple.mpegurl")]}}
        report = enrich_report_from_har(har)
        self.assertEqual(report["catalog"]["channels"][0]["name"], "Channel One")
        self.assertEqual(report["catalog"]["channels"][0]["stream_url"], "https://media.example.test/live.m3u8")
        self.assertEqual(report["catalog"]["categories"][0]["name"], "News")

    def test_merges_universal_analysis_report_without_losing_capture_catalog(self):
        base = {
            "schema": "hama.cs3.universal-analysis/v1",
            "artifact": {"kind": "ANDROID_APK", "metadata": {"name": "General TV"}},
            "adapters": ["android.apk.static"],
            "findings": [],
            "source_report": {
                "apk": {"app_label": "General TV", "package_name": "tv.general"},
                "content_summary": {},
                "findings": [],
            },
        }
        har = {"log": {"entries": [har_entry(
            "https://api.example.test/v1/channels",
            '{"channels":[{"id":"1","name":"News"}]}'
        )]}}
        report = enrich_report_from_har(har, base)
        self.assertEqual(report["apk"]["app_label"], "General TV")
        self.assertEqual(report["catalog"]["channels"][0]["name"], "News")
        self.assertEqual(len(report["source_adapter"]["operations"]), 1)

    def test_deduplicates_repeated_source_endpoints(self):
        entry = har_entry("https://api.example.test/channels", '{"channels":[{"id":"1","name":"News"}]}')
        report = enrich_report_from_har({"log": {"entries": [entry, entry]}})
        self.assertEqual(len(report["source_adapter"]["operations"]), 1)
        self.assertEqual(len(report["catalog"]["channels"]), 1)

    def test_har_evidence_generates_a_verifiable_native_package(self):
        har = {"log": {"entries": [har_entry(
            "https://api.example.test/v1/channels",
            '{"channels":[{"id":"1","name":"News"}]}'
        )]}}
        report = enrich_report_from_har(har)
        with tempfile.TemporaryDirectory() as tmp:
            result = build_64tv_package(report, Path(tmp) / "Captured TV.cs3")
            self.assertEqual(result["generation_status"], "READY")
            self.assertTrue(result["verification"]["valid"])

    def test_signed_stream_url_is_not_embedded(self):
        body = '{"channels":[{"id":"1","name":"News","stream_url":"https://media.example.test/live?token=private"}]}'
        har = {"log": {"entries": [har_entry("https://api.example.test/channels", body)]}}
        report = enrich_report_from_har(har)
        self.assertNotIn("stream_url", report["catalog"]["channels"][0])


if __name__ == "__main__":
    unittest.main()
