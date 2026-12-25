import unittest
from analyzer.backend_plans import BackendPlanRegistry, build_backend_plans

def op(protocol, status="EVIDENCE_BACKED_CANDIDATE", **extra):
    value = {"protocol": protocol, "status": status, "domain": "SEARCH", "operation": "search",
        "method": "POST", "endpoint_template": "/api/search", "request": {"schema": None},
        "response": {"schema": None}, "protocol_id": None, "protocol_operation_name": None}
    value.update(extra)
    return value

class FixtureCustomBackend:
    name = "backend.fixture.binary"
    priority = 10
    api_version = 1
    def supports(self, operation): return operation.get("protocol") == "custom" and operation.get("protocol_id") == "fixture-binary-v1"
    def build_plan(self, operation): return {"adapter": self.name, "transport_interface": "FixtureBinaryTransport", "protocol_id": operation["protocol_id"], "base_url": None, "credentials": None}

class BackendPlanTests(unittest.TestCase):
    def test_rest_plan_uses_injected_transport_and_no_fake_server(self):
        plan = BackendPlanRegistry().plan([op("rest")])[0]
        self.assertEqual("backend.rest.http", plan["adapter"])
        self.assertEqual("RuntimeTransport", plan["transport_interface"])
        self.assertIsNone(plan["base_url"])
        self.assertIsNone(plan["credentials"])
        self.assertFalse(plan["execution_enabled"])
        self.assertEqual("REQUIRES_REAL_APP_VALIDATION", plan["integration_state"])
    def test_graphql_plan_preserves_query_as_unknown(self):
        plan = BackendPlanRegistry().plan([op("graphql", protocol_operation_name="CatalogSearch")])[0]
        self.assertEqual("GraphQLRequestDescriptor", plan["request_model"])
        self.assertEqual("CatalogSearch", plan["operation_name"])
        self.assertIsNone(plan["query_document"])
        self.assertFalse(plan["execution_enabled"])
    def test_custom_protocol_requires_extension_or_explicit_plugin(self):
        base = op("custom", protocol_id="vendor-wire-v1")
        plan = BackendPlanRegistry().plan([base])[0]
        self.assertTrue(plan["extension_required"])
        self.assertIn("extension", " ".join(plan["blockers"]))
        extended = BackendPlanRegistry([FixtureCustomBackend()]).plan([op("custom", protocol_id="fixture-binary-v1")])[0]
        self.assertEqual("backend.fixture.binary", extended["adapter"])
        self.assertIsNone(extended["base_url"])
    def test_unknown_protocol_is_blocked_not_forced_into_http(self):
        plan = BackendPlanRegistry().plan([op("unknown")])[0]
        self.assertEqual("backend.unknown.blocked", plan["adapter"])
        self.assertIsNone(plan["transport_interface"])
        self.assertFalse(plan["execution_enabled"])
    def test_insufficient_evidence_never_enables_execution(self):
        plan = BackendPlanRegistry().plan([op("rest", status="INFERRED_CANDIDATE")])[0]
        self.assertEqual("BLOCKED_EVIDENCE_INSUFFICIENT", plan["integration_state"])
        self.assertFalse(plan["execution_enabled"])
        self.assertTrue(plan["blockers"])
    def test_duplicate_and_ambiguous_adapters_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            BackendPlanRegistry([FixtureCustomBackend(), FixtureCustomBackend()])
        class SamePriority(FixtureCustomBackend):
            name = "backend.fixture.binary.second"
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            BackendPlanRegistry([FixtureCustomBackend(), SamePriority()]).plan([op("custom", protocol_id="fixture-binary-v1")])

if __name__ == "__main__": unittest.main()