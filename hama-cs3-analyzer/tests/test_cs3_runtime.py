from __future__ import annotations

import unittest

from analyzer.cs3_runtime import runtime_execution_gate, validate_runtime_config


def confirmed_config():
    operations = {}
    for name in ("search", "home", "categories", "details", "episodes", "playback"):
        operations[name] = {
            "evidence_status": "CONFIRMED",
            "evidence_refs": [f"fixture:{name}:request-response"],
            "request": {
                "method": "GET",
                "path": f"/v1/{name}",
                "headers": {"Accept": "application/json"},
                "query": {},
                "body": {},
            },
            "response": {"id": "data.id", "title": "data.title"},
        }
    strategies = {
        name: {
            "evidence_status": "CONFIRMED",
            "mode": "synthetic-fixture",
            "evidence_refs": [f"fixture:{name}"],
        }
        for name in ("authentication", "session_strategy", "pagination_strategy", "playback_strategy")
    }
    return {
        "schema_version": 1,
        "base_url": "https://api.example.test",
        "operations": operations,
        "strategies": strategies,
    }


class RuntimeConfigTests(unittest.TestCase):
    def test_confirmed_synthetic_config_passes_without_network(self):
        result = validate_runtime_config(confirmed_config())
        self.assertTrue(result["config_valid"])
        self.assertTrue(result["runtime_ready"])
        self.assertEqual(result["network_requests_performed"], 0)

    def test_empty_or_missing_mappings_fail_closed(self):
        config = {
            "schema_version": 1,
            "base_url": None,
            "operations": {},
            "strategies": {},
        }
        gate = runtime_execution_gate(config)
        self.assertFalse(gate["allowed"])
        self.assertEqual(gate["status"], "BLOCKED")
        self.assertEqual(gate["network_requests_performed"], 0)
        self.assertIn("RUNTIME_OPERATION_MISSING:search", gate["blockers"])

    def test_inferred_evidence_cannot_enable_operation(self):
        config = confirmed_config()
        config["operations"]["search"]["evidence_status"] = "INFERRED"
        result = runtime_execution_gate(config)
        self.assertFalse(result["allowed"])
        self.assertIn("RUNTIME_OPERATION_NOT_CONFIRMED:search", result["blockers"])

    def test_invalid_and_external_paths_are_rejected(self):
        config = confirmed_config()
        config["operations"]["search"]["request"]["path"] = "https://attacker.invalid/collect"
        result = validate_runtime_config(config)
        self.assertFalse(result["config_valid"])
        self.assertIn("RUNTIME_REQUEST_PATH_INVALID:search", result["errors"])

    def test_credentials_in_base_url_or_secret_headers_are_rejected(self):
        config = confirmed_config()
        config["base_url"] = "https://user:password@api.example.test"
        config["operations"]["search"]["request"]["headers"]["Authorization"] = "Bearer fixture"
        result = validate_runtime_config(config)
        self.assertFalse(result["config_valid"])
        self.assertIn("RUNTIME_BASE_URL_MUST_BE_HTTPS_WITHOUT_CREDENTIALS", result["errors"])
        self.assertIn("RUNTIME_REQUEST_HEADERS_INVALID:search", result["errors"])

    def test_missing_evidence_refs_blocks_runtime(self):
        config = confirmed_config()
        config["operations"]["playback"]["evidence_refs"] = []
        result = runtime_execution_gate(config)
        self.assertFalse(result["allowed"])
        self.assertIn("RUNTIME_OPERATION_EVIDENCE_MISSING:playback", result["blockers"])


if __name__ == "__main__":
    unittest.main()
