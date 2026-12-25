import unittest

from analyzer.runtime_adapters import (
    HttpRuntimeAdapter,
    RuntimeAdapterRegistry,
    RuntimeAdapterSelectionError,
    RuntimeOperationCandidate,
)
from analyzer.universal_analysis import Evidence, EvidenceConfidence, EvidenceKind


class CustomProtocolAdapter:
    name = "fixture.custom"

    def supports(self, candidate):
        return candidate.protocol == "fixture-protocol"

    def plan(self, candidate):
        return {"adapter": self.name, "capability": candidate.capability}


class RuntimeAdapterTests(unittest.TestCase):
    def candidate(self, **changes):
        values = {
            "capability": "catalog.search",
            "protocol": "graphql",
            "method": "POST",
            "path_template": "/graphql",
            "evidence": (
                Evidence("captured-fixture", "request-01", EvidenceConfidence.CONFIRMED, kind=EvidenceKind.NETWORK_REQUEST),
            ),
        }
        values.update(changes)
        return RuntimeOperationCandidate(**values)

    def test_http_adapter_creates_plan_without_network_io(self):
        plan = RuntimeAdapterRegistry([HttpRuntimeAdapter()]).plan([self.candidate()])
        self.assertEqual("runtime.http", plan[0]["adapter"])
        self.assertEqual("POST", plan[0]["method"])
        self.assertEqual(["request-01"], plan[0]["evidence_refs"])
        self.assertEqual(0, plan[0]["network_requests_performed"])

    def test_inferred_evidence_cannot_create_runtime_plan(self):
        candidate = self.candidate(evidence=(
            Evidence("decompiler", "symbol-02", EvidenceConfidence.INFERRED, kind=EvidenceKind.STATIC_BINARY),
        ))
        with self.assertRaisesRegex(RuntimeAdapterSelectionError, "lacks confirmed evidence"):
            RuntimeAdapterRegistry([HttpRuntimeAdapter()]).plan([candidate])

    def test_confirmed_static_evidence_cannot_create_runtime_plan(self):
        candidate = self.candidate(evidence=(
            Evidence("decompiler", "method-03", EvidenceConfidence.CONFIRMED,
                     kind=EvidenceKind.STATIC_BINARY),
        ))
        with self.assertRaisesRegex(RuntimeAdapterSelectionError, "lacks confirmed evidence"):
            RuntimeAdapterRegistry([HttpRuntimeAdapter()]).plan([candidate])

    def test_direct_request_capture_can_create_runtime_plan(self):
        plan = RuntimeAdapterRegistry([HttpRuntimeAdapter()]).plan([self.candidate()])
        self.assertEqual(["request-01"], plan[0]["evidence_refs"])

    def test_unknown_protocol_requires_an_extension_adapter(self):
        with self.assertRaisesRegex(RuntimeAdapterSelectionError, "No runtime adapter"):
            RuntimeAdapterRegistry([HttpRuntimeAdapter()]).plan(
                [self.candidate(protocol="vendor-binary")]
            )

    def test_unsafe_path_is_rejected(self):
        with self.assertRaisesRegex(RuntimeAdapterSelectionError, "Unsafe"):
            RuntimeAdapterRegistry([HttpRuntimeAdapter()]).plan(
                [self.candidate(path_template="/api/%2e%2e/private")]
            )

    def test_custom_protocol_adapter_registers_without_core_changes(self):
        registry = RuntimeAdapterRegistry([HttpRuntimeAdapter(), CustomProtocolAdapter()])
        plan = registry.plan([self.candidate(protocol="fixture-protocol")])
        self.assertEqual("fixture.custom", plan[0]["adapter"])
        self.assertEqual(("runtime.http", "fixture.custom"), registry.adapter_names)

    def test_duplicate_adapter_name_is_rejected(self):
        registry = RuntimeAdapterRegistry([HttpRuntimeAdapter()])
        with self.assertRaisesRegex(ValueError, "already registered"):
            registry.register(HttpRuntimeAdapter())


if __name__ == "__main__":
    unittest.main()
