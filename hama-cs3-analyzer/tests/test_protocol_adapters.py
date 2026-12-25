import unittest
from analyzer.protocol_adapters import (ProtocolAdapterRegistry, ProtocolDescriptor, classify_protocol)
from analyzer.universal_analysis import CanonicalFinding, Evidence, EvidenceConfidence, EvidenceKind

def finding(protocol="https", method="POST", path="/api/items", attributes=None):
    return CanonicalFinding("catalog.search", "search", protocol, method, path,
        (Evidence("fixture", "capture:1", EvidenceConfidence.INFERRED, kind=EvidenceKind.NETWORK_REQUEST),),
        attributes or {})

class FixtureBinaryAdapter:
    name = "protocol.fixture-binary"
    api_version = 1
    def supports(self, descriptor): return descriptor.family == "custom" and descriptor.protocol_id == "vendor-binary-v1"
    def normalize(self, descriptor): return {"adapter": self.name, "protocol_id": descriptor.protocol_id, "schema": None}

class ProtocolAdapterTests(unittest.TestCase):
    def setUp(self): self.registry = ProtocolAdapterRegistry()
    def test_explicit_rest_is_declared_but_schema_is_not_invented(self):
        result = self.registry.normalize(finding(attributes={"protocol_family": "rest"}))
        self.assertEqual("DECLARED", result["classification"])
        self.assertEqual("protocol.rest", result["adapter"])
        self.assertIsNone(result["payload_schema"])
        self.assertEqual("UNKNOWN", result["request_shape"])
    def test_graphql_endpoint_heuristic_is_only_an_inferred_candidate(self):
        result = self.registry.normalize(finding(path="/graphql"))
        self.assertEqual("INFERRED_CANDIDATE", result["classification"])
        self.assertEqual("protocol.graphql", result["adapter"])
        self.assertIsNone(result["operation_type"])
        self.assertIsNone(result["variables_schema"])
    def test_explicit_graphql_family_is_declared(self):
        result = self.registry.normalize(finding(path="/gateway", attributes={"protocol_family": "graphql", "operation_name": "CatalogSearch"}))
        self.assertEqual("DECLARED", result["classification"])
        self.assertEqual("CatalogSearch", result["operation_name"])
    def test_custom_protocol_requires_explicit_identifier(self):
        bad = self.registry.normalize(finding(attributes={"protocol_family": "custom"}))
        self.assertEqual("unknown", bad["family"])
        good_registry = ProtocolAdapterRegistry([FixtureBinaryAdapter()])
        good = good_registry.normalize(finding(protocol="tcp", path="/", attributes={"protocol_family": "custom", "protocol_id": "vendor-binary-v1"}))
        self.assertEqual("protocol.fixture-binary", good["adapter"])
        self.assertIsNone(good["schema"])
    def test_unclassified_http_is_not_assumed_rest(self):
        result = self.registry.normalize(finding())
        self.assertEqual("unknown", result["family"])
        self.assertEqual("protocol.unknown", result["adapter"])
        self.assertTrue(result["requires_protocol_evidence"])
    def test_invalid_adapter_contract_is_rejected(self):
        class Invalid:
            name = "bad.adapter"
            api_version = 99
            def supports(self, descriptor): return True
            def normalize(self, descriptor): return {}
        with self.assertRaisesRegex(ValueError, "API version"):
            ProtocolAdapterRegistry([Invalid()])
    def test_duplicate_adapter_name_is_rejected(self):
        from analyzer.protocol_adapters import UnknownProtocolAdapter
        with self.assertRaisesRegex(ValueError, "duplicate"):
            ProtocolAdapterRegistry([UnknownProtocolAdapter(), UnknownProtocolAdapter()])

if __name__ == "__main__": unittest.main()