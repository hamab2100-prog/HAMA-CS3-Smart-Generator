"""Strict structural and evidence preflight for generated CS3 contracts."""
from __future__ import annotations

from typing import Any

_REQUIRED_OPERATIONS = ("search", "home", "categories", "details", "episodes", "playback")
_REQUIRED_STRATEGIES = ("authentication", "session_strategy", "pagination_strategy", "playback_strategy")
_VALID_EVIDENCE = {"CONFIRMED", "INFERRED", "UNKNOWN"}
_APPLICATION_FIELDS = ("package_name", "label", "version_name", "sha256")
_DOMAIN_FIELDS = ("confirmed_count", "inferred_count", "symbols")


def validate_integration_contract(contract: Any) -> dict[str, Any]:
    """Validate nested contract types without treating inferred evidence as confirmed."""
    errors: list[str] = []
    blockers: list[str] = []

    if not isinstance(contract, dict):
        return {
            "contract_valid": False, "integration_ready": False,
            "status": "INVALID_CONTRACT",
            "errors": ["CONTRACT_MUST_BE_OBJECT"],
            "blockers": ["CONTRACT_MUST_BE_OBJECT"],
            "required_operations": list(_REQUIRED_OPERATIONS),
        }

    if type(contract.get("schema_version")) is not int or contract.get("schema_version") != 1:
        errors.append("UNSUPPORTED_SCHEMA_VERSION")

    application = contract.get("application")
    if not isinstance(application, dict):
        errors.append("APPLICATION_METADATA_MUST_BE_OBJECT")
    else:
        for field in _APPLICATION_FIELDS:
            value = application.get(field)
            if value is not None and not isinstance(value, str):
                errors.append(f"APPLICATION_FIELD_INVALID:{field}")
        digest = application.get("sha256")
        if isinstance(digest, str) and digest != "" and (
            len(digest) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in digest)
        ):
            errors.append("APPLICATION_SHA256_INVALID")

    domains = contract.get("domains")
    if not isinstance(domains, dict):
        errors.append("DOMAINS_MUST_BE_OBJECT")
    else:
        for name, domain in domains.items():
            if not isinstance(name, str) or not isinstance(domain, dict):
                errors.append(f"DOMAIN_ENTRY_INVALID:{name}")
                continue
            evidence = domain.get("evidence_status", "UNKNOWN")
            if not isinstance(evidence, str) or evidence not in _VALID_EVIDENCE:
                errors.append(f"DOMAIN_EVIDENCE_STATUS_INVALID:{name}")
            for field in _DOMAIN_FIELDS:
                value = domain.get(field)
                if field in ("confirmed_count", "inferred_count"):
                    if type(value) is not int or value < 0:
                        errors.append(f"DOMAIN_COUNT_INVALID:{name}:{field}")
                elif not isinstance(value, list) or any(not isinstance(x, str) for x in value):
                    errors.append(f"DOMAIN_SYMBOLS_INVALID:{name}")
            mapping = domain.get("runtime_mapping")
            if evidence == "CONFIRMED" and not isinstance(mapping, dict):
                blockers.append(f"CONFIRMED_DOMAIN_MAPPING_MISSING:{name}")
            if evidence != "CONFIRMED" and mapping is not None:
                errors.append(f"UNCONFIRMED_DOMAIN_HAS_RUNTIME_MAPPING:{name}")

    leads = contract.get("evidence_leads")
    if not isinstance(leads, list):
        errors.append("EVIDENCE_LEADS_MUST_BE_ARRAY")
    else:
        for index, lead in enumerate(leads):
            if not isinstance(lead, dict):
                errors.append(f"EVIDENCE_LEAD_INVALID:{index}")
                continue
            for field in ("domain", "title", "confidence", "engine", "detail"):
                if not isinstance(lead.get(field), str):
                    errors.append(f"EVIDENCE_LEAD_FIELD_INVALID:{index}:{field}")

    edges = contract.get("architecture_edges")
    if not isinstance(edges, list):
        errors.append("ARCHITECTURE_EDGES_MUST_BE_ARRAY")
    else:
        for index, edge in enumerate(edges):
            if not isinstance(edge, dict):
                errors.append(f"ARCHITECTURE_EDGE_INVALID:{index}")
                continue
            for field in ("source", "source_layer", "target", "target_layer", "relation", "confidence"):
                if not isinstance(edge.get(field), str):
                    errors.append(f"ARCHITECTURE_EDGE_FIELD_INVALID:{index}:{field}")

    operations = contract.get("api_operations")
    if not isinstance(operations, dict):
        errors.append("API_OPERATIONS_MUST_BE_OBJECT")
        operations = {}
    for operation in _REQUIRED_OPERATIONS:
        mapping = operations.get(operation)
        if mapping is None:
            blockers.append(f"OPERATION_MAPPING_MISSING:{operation}")
            continue
        if not isinstance(mapping, dict):
            errors.append(f"OPERATION_MAPPING_INVALID:{operation}")
            continue
        evidence = mapping.get("evidence_status")
        if not isinstance(evidence, str) or evidence not in _VALID_EVIDENCE:
            errors.append(f"OPERATION_EVIDENCE_STATUS_INVALID:{operation}")
        elif evidence != "CONFIRMED":
            blockers.append(f"OPERATION_NOT_CONFIRMED:{operation}")
        if not isinstance(mapping.get("request"), dict):
            blockers.append(f"OPERATION_REQUEST_SCHEMA_MISSING:{operation}")
        if not isinstance(mapping.get("response"), dict):
            blockers.append(f"OPERATION_RESPONSE_SCHEMA_MISSING:{operation}")

    for strategy in _REQUIRED_STRATEGIES:
        value = contract.get(strategy)
        if value is None:
            blockers.append(f"RUNTIME_STRATEGY_MISSING:{strategy}")
        elif not isinstance(value, dict):
            errors.append(f"RUNTIME_STRATEGY_INVALID:{strategy}")
        elif not isinstance(value.get("evidence_status"), str) or value.get("evidence_status") not in _VALID_EVIDENCE:
            errors.append(f"RUNTIME_STRATEGY_EVIDENCE_STATUS_INVALID:{strategy}")
        elif value.get("evidence_status") != "CONFIRMED":
            blockers.append(f"RUNTIME_STRATEGY_NOT_CONFIRMED:{strategy}")

    playback_architecture = contract.get("playback_architecture")
    if playback_architecture is None:
        blockers.append("PLAYBACK_ARCHITECTURE_MISSING")
    elif not isinstance(playback_architecture, dict):
        errors.append("PLAYBACK_ARCHITECTURE_INVALID")
    else:
        architecture = playback_architecture.get("architecture")
        confidence = playback_architecture.get("confidence")
        capability = playback_architecture.get("cloudstream_capability")
        if not isinstance(architecture, str) or not architecture:
            errors.append("PLAYBACK_ARCHITECTURE_TYPE_INVALID")
        if confidence not in _VALID_EVIDENCE:
            errors.append("PLAYBACK_ARCHITECTURE_CONFIDENCE_INVALID")
        elif confidence != "CONFIRMED":
            blockers.append("PLAYBACK_ARCHITECTURE_NOT_CONFIRMED")
        if capability not in {"EXTRACTABLE_URL", "RECONSTRUCTABLE_REQUEST"}:
            blockers.append("PLAYBACK_CAPABILITY_NOT_CLOUDSTREAM_READY")

    status = contract.get("integration_status")
    if not isinstance(status, str):
        errors.append("INTEGRATION_STATUS_INVALID")
    elif status != "INTEGRATED":
        blockers.append("CONTRACT_NOT_MARKED_INTEGRATED")

    errors = sorted(set(errors))
    blockers = sorted(set(blockers))
    valid = not errors
    ready = valid and not blockers
    return {
        "contract_valid": valid,
        "integration_ready": ready,
        "status": "READY_FOR_REAL_APP_ACCEPTANCE" if ready else ("INVALID_CONTRACT" if not valid else "BLOCKED"),
        "errors": errors,
        "blockers": blockers,
        "required_operations": list(_REQUIRED_OPERATIONS),
    }
