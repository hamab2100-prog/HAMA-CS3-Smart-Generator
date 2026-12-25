"""Conservative synthesis of typed operation contracts from canonical evidence.
Schema shapes are accepted only as value-free hints tied to matching confirmed evidence.
Generated contracts remain non-executable until separate real-app validation.
"""
from __future__ import annotations
from typing import Any, Mapping
from analyzer.universal_analysis import CanonicalFinding, Evidence, EvidenceConfidence, EvidenceKind, is_runtime_authorizing_evidence

DOMAIN_ALIASES = {
    "search": "SEARCH", "home": "LIVE_TV", "live": "LIVE_TV",
    "live_tv": "LIVE_TV", "channels": "CHANNELS", "categories": "CATEGORIES",
    "movies": "MOVIES", "movie": "MOVIES", "series": "SERIES",
    "episodes": "EPISODES", "details": "DETAILS", "playback": "PLAYBACK",
}
SAFE_SCHEMA_TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}
SAFE_FORMATS = {"date", "date-time", "time", "uri", "uuid"}
SENSITIVE_KEY_PARTS = ("password", "passwd", "token", "secret", "cookie", "credential", "authorization", "api_key", "access_key")

def _safe_schema(value: Any, *, depth: int = 0, budget: list[int] | None = None) -> dict[str, Any] | None:
    """Keep only structural JSON-schema metadata; never copy example/default/enum values."""
    if budget is None: budget = [0]
    if depth > 6 or not isinstance(value, Mapping): return None
    budget[0] += 1
    if budget[0] > 128: return None
    result: dict[str, Any] = {}
    kind = value.get("type")
    if isinstance(kind, str) and kind in SAFE_SCHEMA_TYPES: result["type"] = kind
    fmt = value.get("format")
    if isinstance(fmt, str) and fmt in SAFE_FORMATS: result["format"] = fmt
    if isinstance(value.get("additionalProperties"), bool):
        result["additionalProperties"] = value["additionalProperties"]
    required = value.get("required")
    if isinstance(required, list):
        safe_required = [x for x in required if isinstance(x, str) and len(x) <= 80 and not any(part in x.lower() for part in SENSITIVE_KEY_PARTS)]
        if safe_required: result["required"] = sorted(set(safe_required))[:64]
    properties = value.get("properties")
    if isinstance(properties, Mapping):
        safe_properties = {}
        for key, child in list(properties.items())[:64]:
            if not isinstance(key, str) or not key or len(key) > 80 or not key.replace("_", "").replace("-", "").isalnum(): continue
            if any(part in key.lower() for part in SENSITIVE_KEY_PARTS): continue
            normalized = _safe_schema(child, depth=depth + 1, budget=budget)
            if normalized is not None: safe_properties[key] = normalized
        if safe_properties: result["properties"] = safe_properties
    items = value.get("items")
    if isinstance(items, Mapping):
        normalized = _safe_schema(items, depth=depth + 1, budget=budget)
        if normalized is not None: result["items"] = normalized
    return result or None

def _schema_for(finding: CanonicalFinding, field: str, evidence_kind: EvidenceKind) -> dict[str, Any] | None:
    schema = finding.attributes.get(field)
    reference = finding.attributes.get(field + "_evidence_ref")
    if not isinstance(reference, str) or not reference.strip(): return None
    authorized = any(
        item.locator == reference and item.confidence is EvidenceConfidence.CONFIRMED
        and item.kind in {evidence_kind, EvidenceKind.MANUAL_VERIFIED}
        for item in finding.evidence
    )
    return _safe_schema(schema) if authorized else None

def synthesize_operation_contract(finding: CanonicalFinding, protocol: Mapping[str, Any] | None = None) -> dict[str, Any]:
    attrs = finding.attributes
    explicit_domain = attrs.get("cs3_domain")
    if isinstance(explicit_domain, str) and explicit_domain.upper() in set(DOMAIN_ALIASES.values()):
        domain, mapping_basis = explicit_domain.upper(), "EXPLICIT_METADATA"
    else:
        leaf = finding.capability.rsplit(".", 1)[-1].replace("-", "_").lower()
        domain = DOMAIN_ALIASES.get(leaf)
        mapping_basis = "CAPABILITY_NAME_HEURISTIC" if domain else "UNMAPPED"
    request_evidence = [item for item in finding.evidence if is_runtime_authorizing_evidence(item)]
    response_evidence = [item for item in finding.evidence if item.confidence is EvidenceConfidence.CONFIRMED and item.kind in {EvidenceKind.NETWORK_RESPONSE, EvidenceKind.MANUAL_VERIFIED}]
    proto = dict(protocol or {})
    protocol_declared = proto.get("classification") == "DECLARED"
    if domain is None:
        status = "UNMAPPED"
    elif request_evidence and mapping_basis == "EXPLICIT_METADATA" and protocol_declared:
        status = "EVIDENCE_BACKED_CANDIDATE"
    else:
        status = "INFERRED_CANDIDATE"
    return {
        "domain": domain, "mapping_basis": mapping_basis, "status": status,
        "operation": finding.operation, "protocol": proto.get("family", "unknown"),
        "protocol_classification": proto.get("classification", "UNCLASSIFIED"),
        "transport": proto.get("transport"), "method": finding.method.upper() if isinstance(finding.method, str) else None,
        "endpoint_template": finding.path_template, "protocol_id": proto.get("protocol_id"),
        "request": {"schema": _schema_for(finding, "request_schema", EvidenceKind.NETWORK_REQUEST),
                    "evidence_refs": [item.locator for item in request_evidence]},
        "response": {"schema": _schema_for(finding, "response_schema", EvidenceKind.NETWORK_RESPONSE),
                     "evidence_refs": [item.locator for item in response_evidence]},
        "execution_ready": False,
        "limitations": ["No request or response payload values are synthesized.",
                        "Authentication, pagination, content identifiers, and playback semantics require separate evidence.",
                        "A candidate contract is not a validated app integration."],
    }

def synthesize_operation_contracts(findings, protocol_analysis):
    """Preserve finding order and pair descriptors by their same index."""
    output = []
    protocols = list(protocol_analysis)
    for index, finding in enumerate(findings):
        output.append(synthesize_operation_contract(finding, protocols[index] if index < len(protocols) else None))
    return output