"""Fail-closed release readiness checks for generated synthetic CS3 scaffolds."""
from __future__ import annotations
from pathlib import Path
from typing import Any, Mapping
from analyzer.cs3_manifest import verify_generation_manifest

def evaluate_release_gate(report: Mapping[str, Any], manifest_path: str | Path,
                          integration_contract: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Allow synthetic scaffold release only; never authorize real integration."""
    checks = []
    blockers = []
    def record(name: str, passed: bool, detail: str):
        checks.append({"name": name, "passed": bool(passed), "detail": detail})
        if not passed: blockers.append(name)
    runtime_plans = report.get("runtime_plans", [])
    runtime_ok = isinstance(runtime_plans, list) and all(
        isinstance(item, Mapping) and item.get("network_requests_performed") == 0
        for item in runtime_plans)
    record("RUNTIME_NETWORK_IO_DISABLED", runtime_ok, "Every runtime plan must explicitly declare zero network requests.")
    backend_plans = report.get("backend_plans", [])
    backend_ok = isinstance(backend_plans, list) and all(
        isinstance(item, Mapping) and item.get("execution_enabled") is False
        and item.get("base_url") is None and item.get("credentials") is None
        for item in backend_plans)
    record("BACKEND_EXECUTION_DISABLED", backend_ok, "Backend plans must be disabled and contain no base URL or credentials.")
    operation_contracts = report.get("operation_contracts", [])
    contracts_ok = isinstance(operation_contracts, list) and all(
        isinstance(item, Mapping) and item.get("execution_ready") is False
        for item in operation_contracts)
    record("OPERATION_CONTRACTS_NON_EXECUTABLE", contracts_ok, "Every operation contract must remain non-executable.")
    exchanges = report.get("exchanges", [])
    exchanges_ok = isinstance(exchanges, list) and all(
        isinstance(item, Mapping) and item.get("runtime_authorized") is False
        for item in exchanges)
    record("EXCHANGES_NOT_RUNTIME_AUTHORIZED", exchanges_ok, "Correlated evidence cannot authorize runtime behavior.")
    contract_ok = isinstance(integration_contract, Mapping)
    if contract_ok:
        contract_ok = integration_contract.get("integration_status") == "REQUIRES_REAL_APP_EVIDENCE"
        mappings = integration_contract.get("api_operations")
        contract_ok = contract_ok and isinstance(mappings, Mapping) and all(value is None for value in mappings.values())
    record("REAL_APP_INTEGRATION_STILL_BLOCKED", contract_ok, "No app-specific operation mapping may be treated as ready before real-app evidence.")
    try:
        manifest_result = verify_generation_manifest(manifest_path)
        manifest_ok = bool(manifest_result.get("valid"))
    except (OSError, ValueError, TypeError):
        manifest_result = {"valid": False, "status": "UNAVAILABLE", "errors": ["MANIFEST_VERIFICATION_FAILED"]}
        manifest_ok = False
    record("GENERATION_MANIFEST_VERIFIED", manifest_ok, "All generated files must match the recorded manifest hashes.")
    return {
        "schema_version": 1,
        "status": "SAFE_SYNTHETIC_ONLY" if not blockers else "BLOCKED",
        "synthetic_scaffold_release_allowed": not blockers,
        "real_app_integration_allowed": False,
        "real_app_validation_required": True,
        "checks": checks,
        "blockers": blockers,
        "manifest": {"status": manifest_result.get("status"), "valid": manifest_ok},
        "required_next_step": "Supply authorized target-app evidence, implement its backend adapter, and complete real-app validation.",
    }