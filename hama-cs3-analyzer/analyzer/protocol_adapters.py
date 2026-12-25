"""Evidence-led protocol classification and extensible protocol adapters.
No adapter invents endpoints, payloads, schemas, or authentication behavior.
"""
from __future__ import annotations
from dataclasses import asdict, dataclass
from importlib.metadata import entry_points
from typing import Any, Iterable, Protocol
from analyzer.universal_analysis import CanonicalFinding, EvidenceKind

PROTOCOL_API_VERSION = 1
KNOWN_FAMILIES = {"rest", "graphql", "custom", "unknown"}

@dataclass(frozen=True)
class ProtocolDescriptor:
    family: str
    classification: str
    transport: str | None
    method: str | None
    endpoint_template: str | None
    protocol_id: str | None
    operation_name: str | None
    request_shape: str
    evidence_refs: tuple[str, ...]

class ProtocolAdapter(Protocol):
    name: str
    def supports(self, descriptor: ProtocolDescriptor) -> bool: ...
    def normalize(self, descriptor: ProtocolDescriptor) -> dict[str, Any]: ...

def classify_protocol(finding: CanonicalFinding) -> ProtocolDescriptor:
    """Use explicit adapter metadata; endpoint heuristics remain INFERRED candidates."""
    attrs = finding.attributes if isinstance(finding.attributes, dict) else {}
    declared = attrs.get("protocol_family")
    family = declared.strip().lower() if isinstance(declared, str) else ""
    if family not in KNOWN_FAMILIES - {"unknown"}:
        family = "unknown"
        classification = "UNCLASSIFIED"
        path = (finding.path_template or "").lower().rstrip("/")
        if path.endswith("/graphql") or path == "graphql":
            family, classification = "graphql", "INFERRED_CANDIDATE"
    else:
        classification = "DECLARED"
    protocol_id = attrs.get("protocol_id")
    if family == "custom":
        if not isinstance(protocol_id, str) or not protocol_id.strip() or len(protocol_id) > 128:
            family, classification, protocol_id = "unknown", "UNCLASSIFIED", None
    else:
        protocol_id = None
    operation_name = attrs.get("operation_name")
    if not isinstance(operation_name, str) or not operation_name.strip() or len(operation_name) > 128:
        operation_name = None
    transport = finding.protocol.lower() if isinstance(finding.protocol, str) else None
    if transport not in {"http", "https", "websocket", "grpc", "tcp", "udp"}:
        transport = None
    evidence_refs = tuple(
        item.locator for item in finding.evidence
        if item.source.strip() and item.locator.strip()
        and item.kind in {EvidenceKind.NETWORK_REQUEST, EvidenceKind.NETWORK_RESPONSE, EvidenceKind.STATIC_SOURCE, EvidenceKind.STATIC_BINARY, EvidenceKind.MANUAL_VERIFIED}
    )
    return ProtocolDescriptor(
        family=family, classification=classification, transport=transport,
        method=finding.method.upper() if isinstance(finding.method, str) else None,
        endpoint_template=finding.path_template, protocol_id=protocol_id,
        operation_name=operation_name, request_shape="UNKNOWN", evidence_refs=evidence_refs,
    )

class RestProtocolAdapter:
    name = "protocol.rest"
    api_version = PROTOCOL_API_VERSION
    def supports(self, descriptor): return descriptor.family == "rest"
    def normalize(self, descriptor):
        return {"adapter": self.name, **asdict(descriptor),
            "resource_semantics": "NOT_INFERRED", "payload_schema": None}

class GraphQLProtocolAdapter:
    name = "protocol.graphql"
    api_version = PROTOCOL_API_VERSION
    def supports(self, descriptor): return descriptor.family == "graphql"
    def normalize(self, descriptor):
        return {"adapter": self.name, **asdict(descriptor),
            "operation_type": None, "selection_schema": None, "variables_schema": None}

class CustomProtocolAdapter:
    name = "protocol.custom"
    api_version = PROTOCOL_API_VERSION
    def supports(self, descriptor): return descriptor.family == "custom" and bool(descriptor.protocol_id)
    def normalize(self, descriptor):
        return {"adapter": self.name, **asdict(descriptor),
            "protocol_extension_id": descriptor.protocol_id, "message_schema": None}

class UnknownProtocolAdapter:
    name = "protocol.unknown"
    api_version = PROTOCOL_API_VERSION
    def supports(self, descriptor): return descriptor.family == "unknown"
    def normalize(self, descriptor):
        return {"adapter": self.name, **asdict(descriptor), "requires_protocol_evidence": True}

class ProtocolAdapterRegistry:
    def __init__(self, adapters: Iterable[ProtocolAdapter] | None = None):
        configured = list(adapters) if adapters is not None else [
            RestProtocolAdapter(), GraphQLProtocolAdapter(), CustomProtocolAdapter(),
            UnknownProtocolAdapter(), *load_protocol_adapters()]
        self._adapters = {}
        for adapter in configured:
            name = getattr(adapter, "name", None)
            version = getattr(adapter, "api_version", PROTOCOL_API_VERSION)
            if not isinstance(name, str) or not name.strip() or len(name) > 128:
                raise ValueError("protocol adapter name must be non-empty and bounded")
            if type(version) is not int or version != PROTOCOL_API_VERSION:
                raise ValueError("unsupported protocol adapter API version")
            if not callable(getattr(adapter, "supports", None)) or not callable(getattr(adapter, "normalize", None)):
                raise TypeError("protocol adapter must implement supports() and normalize()")
            if name in self._adapters: raise ValueError("duplicate protocol adapter: " + name)
            self._adapters[name] = adapter
    def normalize(self, finding: CanonicalFinding) -> dict[str, Any]:
        descriptor = classify_protocol(finding)
        selected = [a for a in self._adapters.values() if a.supports(descriptor)]
        if len(selected) != 1:
            raise ValueError("protocol descriptor must resolve to exactly one adapter")
        result = selected[0].normalize(descriptor)
        result["capability"] = finding.capability
        result["operation"] = finding.operation
        return result
    @property
    def adapter_names(self): return tuple(self._adapters)

def load_protocol_adapters():
    loaded = []
    for entry in entry_points(group="hama_cs3.protocol_adapters"):
        factory = entry.load()
        loaded.append(factory() if isinstance(factory, type) else factory)
    return loaded