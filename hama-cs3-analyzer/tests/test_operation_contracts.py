import unittest
from analyzer.operation_contracts import synthesize_operation_contract
from analyzer.protocol_adapters import ProtocolAdapterRegistry
from analyzer.universal_analysis import CanonicalFinding, Evidence, EvidenceConfidence, EvidenceKind

class OperationContractTests(unittest.TestCase):
    def make(self, *, attrs=None, evidence=None, capability="catalog.search", protocol="https", method="GET", path="/v1/search"):
        return CanonicalFinding(capability, "search", protocol, method, path, tuple(evidence or ()), attrs or {})
    def test_unconfirmed_findings_are_candidates_not_executable(self):
        finding = self.make(evidence=[Evidence("static", "SearchRepo", EvidenceConfidence.INFERRED, kind=EvidenceKind.STATIC_SOURCE)])
        proto = ProtocolAdapterRegistry().normalize(finding)
        result = synthesize_operation_contract(finding, proto)
        self.assertEqual("SEARCH", result["domain"])
        self.assertEqual("INFERRED_CANDIDATE", result["status"])
        self.assertFalse(result["execution_ready"])
        self.assertEqual([], result["request"]["evidence_refs"])
    def test_evidence_backed_candidate_requires_explicit_domain_and_declared_protocol(self):
        evidence = Evidence("capture", "request:7", EvidenceConfidence.CONFIRMED, kind=EvidenceKind.NETWORK_REQUEST)
        finding = self.make(attrs={"cs3_domain": "SEARCH", "protocol_family": "rest"}, evidence=[evidence])
        proto = ProtocolAdapterRegistry().normalize(finding)
        result = synthesize_operation_contract(finding, proto)
        self.assertEqual("EVIDENCE_BACKED_CANDIDATE", result["status"])
        self.assertEqual(["request:7"], result["request"]["evidence_refs"])
        self.assertFalse(result["execution_ready"])
    def test_unknown_capability_is_not_forced_into_a_cs3_domain(self):
        finding = self.make(capability="vendor.custom_operation")
        result = synthesize_operation_contract(finding)
        self.assertIsNone(result["domain"])
        self.assertEqual("UNMAPPED", result["status"])
    def test_schema_requires_matching_confirmed_evidence_and_drops_values(self):
        request = Evidence("capture", "request:1", EvidenceConfidence.CONFIRMED, kind=EvidenceKind.NETWORK_REQUEST)
        finding = self.make(attrs={"request_schema_evidence_ref": "request:1", "request_schema": {
            "type": "object", "required": ["query", "access_token"],
            "properties": {"query": {"type": "string", "default": "private"},
                           "access_token": {"type": "string"},
                           "page": {"type": "integer", "enum": [1, 2]}}}}, evidence=[request])
        result = synthesize_operation_contract(finding)
        schema = result["request"]["schema"]
        self.assertEqual("object", schema["type"])
        self.assertEqual(["query"], schema["required"])
        self.assertNotIn("access_token", schema["properties"])
        self.assertNotIn("default", str(schema))
        self.assertNotIn("enum", str(schema))
    def test_schema_is_not_accepted_without_matching_confirmed_evidence(self):
        finding = self.make(attrs={"request_schema_evidence_ref": "req", "request_schema": {"type": "object"}})
        self.assertIsNone(synthesize_operation_contract(finding)["request"]["schema"])
    def test_response_schema_requires_confirmed_response_evidence(self):
        response = Evidence("capture", "response:1", EvidenceConfidence.CONFIRMED, kind=EvidenceKind.NETWORK_RESPONSE)
        finding = self.make(attrs={"response_schema_evidence_ref": "response:1", "response_schema": {"type": "array", "items": {"type": "string"}}}, evidence=[response])
        self.assertEqual("array", synthesize_operation_contract(finding)["response"]["schema"]["type"])
    def test_schema_depth_and_budget_are_bounded(self):
        deep = {"type": "object"}
        cursor = deep
        for _ in range(10): cursor["properties"] = {"next": {"type": "object"}}; cursor = cursor["properties"]["next"]
        request = Evidence("capture", "request:1", EvidenceConfidence.CONFIRMED, kind=EvidenceKind.NETWORK_REQUEST)
        finding = self.make(attrs={"request_schema_evidence_ref": "request:1", "request_schema": deep}, evidence=[request])
        result = synthesize_operation_contract(finding)
        self.assertIsNotNone(result["request"]["schema"])
        self.assertLessEqual(str(result["request"]["schema"]).count("properties"), 6)

if __name__ == "__main__": unittest.main()