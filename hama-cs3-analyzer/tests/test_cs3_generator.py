from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from analyzer.cs3_blueprint import build_blueprint
from analyzer.cs3_generator import generate_cs3_package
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

    def test_generator_writes_json_and_readme(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = generate_cs3_package(empty_report(), tmp)
            blueprint_path = Path(tmp) / "cs3_blueprint.json"
            readme_path = Path(tmp) / "README.md"
            self.assertTrue(blueprint_path.is_file())
            self.assertTrue(readme_path.is_file())
            saved = json.loads(blueprint_path.read_text(encoding="utf-8"))
            self.assertEqual(saved["generation_status"], "BLOCKED")
            self.assertEqual(result["generation_status"], "BLOCKED")
            self.assertIn("does not claim", readme_path.read_text(encoding="utf-8"))

    def test_cli_generates_blueprint_from_saved_analysis_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "analysis_report.json"
            output_dir = Path(tmp) / "out"
            report_path.write_text(json.dumps(empty_report()), encoding="utf-8")
            self.assertEqual(cli_main(["generate-cs3", str(report_path), "--out-dir", str(output_dir)]), 0)
            self.assertTrue((output_dir / "cs3_blueprint.json").is_file())
            self.assertTrue((output_dir / "README.md").is_file())

    def test_invalid_report_type_rejected(self):
        with self.assertRaises(TypeError):
            build_blueprint([])


if __name__ == "__main__":
    unittest.main()
