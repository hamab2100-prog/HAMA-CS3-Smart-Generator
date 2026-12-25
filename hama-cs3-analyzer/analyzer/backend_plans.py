"""Provider backend planning across REST, GraphQL, and custom protocols.
Plans are declarative only: no base URL, credentials, payload, or network client is invented.
"""
from __future__ import annotations
from importlib.metadata import entry_points
from typing import Any, Iterable, Mapping, Protocol

BACKEND_ADAPTER_API_VERSION = 1

class BackendPlanAdapter(Protocol):
    name: str
    priority: int
    def supports(self, operation: Mapping[str, Any]) -> bool: ...
    def build_plan(self, operation: Mapping[str, Any]) -> dict[str, Any]: ...

class RestBackendPlanAdapter:
    name = "backend.rest.http"
    priority = 0
    api_version = BACKEND_ADAPTER_API_VERSION
    def supports(self, operation): return operation.get("protocol") == "rest"
    def build_plan(self, operation):
        return {"adapter": self.name, "backend_interface": "ProviderBackend",
            "transport_interface": "RuntimeTransport", "request_model": "HttpRequestDescriptor",
            "method": operation.get("method"), "endpoint_template": operation.get("endpoint_template"),
            "request_schema": operation.get("request", {}).get("schema"),
            "response_schema": operation.get("response", {}).get("schema"),
            "base_url": None, "credentials": None, "session_strategy": "UNSPECIFIED"}

class GraphQLBackendPlanAdapter:
    name = "backend.graphql.http"
    priority = 0
    api_version = BACKEND_ADAPTER_API_VERSION
    def supports(self, operation): return operation.get("protocol") == "graphql"
    def build_plan(self, operation):
        return {"adapter": self.name, "backend_interface": "ProviderBackend",
            "transport_interface": "RuntimeTransport", "request_model": "GraphQLRequestDescriptor",
            "endpoint_template": operation.get("endpoint_template"),
            "operation_name": operation.get("protocol_operation_name"),
            "query_document": None, "variables_schema": operation.get("request", {}).get("schema"),
            "response_schema": operation.get("response", {}).get("schema"),
            "base_url": None, "credentials": None, "session_strategy": "UNSPECIFIED"}

class CustomBackendPlanAdapter:
    name = "backend.custom.extension-required"
    priority = 0
    api_version = BACKEND_ADAPTER_API_VERSION
    def supports(self, operation): return operation.get("protocol") == "custom" and bool(operation.get("protocol_id"))
    def build_plan(self, operation):
        return {"adapter": self.name, "backend_interface": "ProviderBackend",
            "transport_interface": "CustomProtocolTransport", "request_model": "OpaqueProtocolMessage",
            "protocol_id": operation.get("protocol_id"), "message_schema": None,
            "extension_required": True, "base_url": None, "credentials": None,
            "session_strategy": "UNSPECIFIED"}

class UnknownBackendPlanAdapter:
    name = "backend.unknown.blocked"
    priority = 0
    api_version = BACKEND_ADAPTER_API_VERSION
    def supports(self, operation): return operation.get("protocol") not in {"rest", "graphql", "custom"}
    def build_plan(self, operation):
        return {"adapter": self.name, "backend_interface": "ProviderBackend",
            "transport_interface": None, "requires_protocol_extension": True,
            "base_url": None, "credentials": None, "session_strategy": "UNSPECIFIED"}

class BackendPlanRegistry:
    def __init__(self, adapters: Iterable[BackendPlanAdapter] | None = None):
        configured = list(adapters) if adapters is not None else [
            RestBackendPlanAdapter(), GraphQLBackendPlanAdapter(),
            CustomBackendPlanAdapter(), UnknownBackendPlanAdapter(), *load_backend_plan_adapters()]
        self._adapters = {}
        for adapter in configured:
            name = getattr(adapter, "name", None)
            version = getattr(adapter, "api_version", BACKEND_ADAPTER_API_VERSION)
            priority = getattr(adapter, "priority", 0)
            if not isinstance(name, str) or not name.strip() or len(name) > 128:
                raise ValueError("backend adapter name must be non-empty and bounded")
            if type(version) is not int or version != BACKEND_ADAPTER_API_VERSION:
                raise ValueError("unsupported backend adapter API version")
            if type(priority) is not int or not -100 <= priority <= 100:
                raise ValueError("backend adapter priority must be between -100 and 100")
            if not callable(getattr(adapter, "supports", None)) or not callable(getattr(adapter, "build_plan", None)):
                raise TypeError("backend adapter must implement supports() and build_plan()")
            if name in self._adapters: raise ValueError("duplicate backend adapter: " + name)
            self._adapters[name] = adapter
    def plan(self, operations: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
        plans = []
        for operation in operations:
            selected = [a for a in self._adapters.values() if a.supports(operation)]
            if not selected: raise ValueError("no backend plan adapter supports operation")
            selected.sort(key=lambda item: getattr(item, "priority", 0), reverse=True)
            if len(selected) > 1 and getattr(selected[0], "priority", 0) == getattr(selected[1], "priority", 0):
                raise ValueError("ambiguous backend plan adapters at the same priority")
            adapter = selected[0]
            candidate = operation.get("status") == "EVIDENCE_BACKED_CANDIDATE"
            plan = adapter.build_plan(operation)
            plan.update({
                "domain": operation.get("domain"), "operation": operation.get("operation"),
                "mapping_status": operation.get("status"),
                "integration_state": "REQUIRES_REAL_APP_VALIDATION" if candidate else "BLOCKED_EVIDENCE_INSUFFICIENT",
                "execution_enabled": False,
                "blockers": [] if candidate else ["Operation mapping lacks explicit domain, declared protocol, and confirmed request evidence."],
            })
            if candidate:
                plan["blockers"].append("Real app request/response, auth/session, and behavior validation remains required.")
            if plan.get("extension_required"):
                plan["blockers"].append("Install or implement a protocol-specific backend extension before integration.")
            plans.append(plan)
        return plans
    @property
    def adapter_names(self): return tuple(self._adapters)

def load_backend_plan_adapters():
    loaded = []
    for entry in entry_points(group="hama_cs3.backend_adapters"):
        factory = entry.load()
        loaded.append(factory() if isinstance(factory, type) else factory)
    return loaded

def build_backend_plans(operations):
    registry = BackendPlanRegistry()
    return registry, registry.plan(operations)