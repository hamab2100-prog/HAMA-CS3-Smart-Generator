"""Preflight validation for generated CS3 provider integration contracts."""
from __future__ import annotations

from typing import Any

_REQUIRED_OPERATIONS = ("search", "home", "categories", "details", "episodes", "playback")
_VALID_EVIDENCE = {"CONFIRMED", "INFERRED", "UNKNOWN"}


def validate_integration_contract(contract: Any) -> dict[str, Any]:
    """Validate contract shape and report whether app-specific integration is evidenced.

    A structurally valid but unintegrated contract is not an error: it is BLOCKED
    until every required operation and runtime strategy has confirmed evidence.
    """
    errors: list[str] = []
    blockers: list[str] = []
    if not isinstance(contract, dict):
        return {
            "contract_valid": False,
            "integration_ready": False,
            "status": "INVALID_CONTRACT",
            "errors": ["CONTRACT_MUST_BE_OBJECT"],
            "blockers": ["CONTRACT_MUST_BE_OBJECT"],
        }

    if contract.get("schema_version") != 1:
        errors.append("UNSUPPORTED_SCHEMA_VERSION")

    application = contract.get("application")
    if not isinstance(application, dict):
        errors.append("APPLICATION_METADATA_MUST_BE_OBJECT")

    domains = contract.get("domains")
    if not isinstance(domains, dict):
        errors.append("DOMAINS_MUST_BE_OBJECT")
    else:
        for name, domain in domains.items():
            if not isinstance(domain, dict):
                errors.append(f"DOMAIN_ENTRY_INVALID:{name}")
                continue
            evidence = domain.get("evidence_status", "UNKNOWN")
            if evidence not in _VALID_EVIDENCE:
                errors.append(f"DOMAIN_EVIDENCE_STATUS_INVALID:{name}")
            mapping = domain.get("runtime_mapping")
            if evidence == "CONFIRMED" and not isinstance(mapping, dict):
                blockers.append(f"CONFIRMED_DOMAIN_MAPPING_MISSING:{name}")
            if evidence != "CONFIRMED" and mapping is not None:
                errors.append(f"UNCONFIRMED_DOMAIN_HAS_RUNTIME_MAPPING:{name}")

    operations = contract.get("api_operations")
    if not isinstance(operations, dict):
        errors.append("API_OPERATIONS_MUST_BE_OBJECT")
        operations = {}
    for operation in _REQUIRED_OPERATIONS:
        mapping = operations.get(operation)
        if not isinstance(mapping, dict):
            blockers.append(f"OPERATION_MAPPING_MISSING:{operation}")
            continue
        if mapping.get("evidence_status") != "CONFIRMED":
            blockers.append(f"OPERATION_NOT_CONFIRMED:{operation}")
        if not isinstance(mapping.get("request"), dict):
            blockers.append(f"OPERATION_REQUEST_SCHEMA_MISSING:{operation}")
        if not isinstance(mapping.get("response"), dict):
            blockers.append(f"OPERATION_RESPONSE_SCHEMA_MISSING:{operation}")

    for strategy in ("authentication", "session_strategy", "pagination_strategy", "playback_strategy"):
        value = contract.get(strategy)
        if not isinstance(value, dict):
            blockers.append(f"RUNTIME_STRATEGY_MISSING:{strategy}")
        elif value.get("evidence_status") != "CONFIRMED":
            blockers.append(f"RUNTIME_STRATEGY_NOT_CONFIRMED:{strategy}")

    if contract.get("integration_status") != "INTEGRATED":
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
