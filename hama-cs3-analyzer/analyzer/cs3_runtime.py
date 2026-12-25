"""Evidence-gated runtime configuration validation for Phase D.

This module validates explicit integration mappings. It performs no network I/O,
stores no credentials, and never derives endpoints from static-analysis clues.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

REQUIRED_OPERATIONS = ("search", "home", "categories", "details", "episodes", "playback")
REQUIRED_STRATEGIES = ("authentication", "session_strategy", "pagination_strategy", "playback_strategy")
ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
_SECRET_FIELD = re.compile(r"(authorization|cookie|password|passwd|token|api[_-]?key|secret)", re.I)


def _is_nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _safe_relative_path(value: Any) -> bool:
    if not _is_nonempty_string(value) or not value.startswith("/") or value.startswith("//"):
        return False
    if any(ord(char) < 32 or char == "\\\\" for char in value):
        return False
    lowered = value.lower()
    if any(token in lowered for token in ("%2e", "%2f", "%5c")):
        return False
    parsed = urlsplit(value)
    return (
        not parsed.scheme and not parsed.netloc and not parsed.query and not parsed.fragment
        and ".." not in parsed.path.split("/")
    )


def validate_runtime_config(config: Any) -> dict[str, Any]:
    """Return deterministic validation results; never contacts the configured host."""
    errors: list[str] = []
    blockers: list[str] = []
    if not isinstance(config, dict):
        return {
            "config_valid": False, "runtime_ready": False, "status": "INVALID",
            "errors": ["RUNTIME_CONFIG_MUST_BE_OBJECT"], "blockers": [],
        }

    if config.get("schema_version") != 1 or type(config.get("schema_version")) is not int:
        errors.append("UNSUPPORTED_RUNTIME_SCHEMA_VERSION")

    base_url = config.get("base_url")
    if not _is_nonempty_string(base_url):
        blockers.append("RUNTIME_BASE_URL_MISSING")
    else:
        try:
            parsed = urlsplit(base_url)
            # Accessing .port also validates malformed and out-of-range ports.
            _ = parsed.port
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                    or any(ord(char) < 32 for char in base_url)):
                errors.append("RUNTIME_BASE_URL_MUST_BE_HTTPS_WITHOUT_CREDENTIALS")
            if parsed.query or parsed.fragment:
                errors.append("RUNTIME_BASE_URL_QUERY_OR_FRAGMENT_FORBIDDEN")
        except ValueError:
            errors.append("RUNTIME_BASE_URL_INVALID")

    operations = config.get("operations")
    if not isinstance(operations, dict):
        errors.append("RUNTIME_OPERATIONS_MUST_BE_OBJECT")
        operations = {}
    for name in REQUIRED_OPERATIONS:
        item = operations.get(name)
        if item is None:
            blockers.append(f"RUNTIME_OPERATION_MISSING:{name}")
            continue
        if not isinstance(item, dict):
            errors.append(f"RUNTIME_OPERATION_INVALID:{name}")
            continue
        if item.get("evidence_status") != "CONFIRMED":
            blockers.append(f"RUNTIME_OPERATION_NOT_CONFIRMED:{name}")
        refs = item.get("evidence_refs")
        if not isinstance(refs, list) or not refs or any(not _is_nonempty_string(x) for x in refs):
            blockers.append(f"RUNTIME_OPERATION_EVIDENCE_MISSING:{name}")
        request = item.get("request")
        response = item.get("response")
        if not isinstance(request, dict):
            errors.append(f"RUNTIME_REQUEST_MAPPING_INVALID:{name}")
        else:
            method = request.get("method")
            if not isinstance(method, str) or method.upper() not in ALLOWED_METHODS:
                errors.append(f"RUNTIME_REQUEST_METHOD_INVALID:{name}")
            if not _safe_relative_path(request.get("path")):
                errors.append(f"RUNTIME_REQUEST_PATH_INVALID:{name}")
            headers = request.get("headers", {})
            if not isinstance(headers, dict) or any(
                not isinstance(k, str) or not isinstance(v, str) or _SECRET_FIELD.search(k)
                for k, v in headers.items()
            ):
                errors.append(f"RUNTIME_REQUEST_HEADERS_INVALID:{name}")
            for field in ("query", "body"):
                mapping = request.get(field, {})
                if not isinstance(mapping, dict) or any(
                    not _is_nonempty_string(key) or not _is_nonempty_string(value)
                    for key, value in mapping.items()
                ):
                    errors.append(f"RUNTIME_REQUEST_{field.upper()}_MAPPING_INVALID:{name}")
        if not isinstance(response, dict) or not response or any(
            not isinstance(k, str) or not _is_nonempty_string(v) for k, v in response.items()
        ):
            errors.append(f"RUNTIME_RESPONSE_MAPPING_INVALID:{name}")

    strategies = config.get("strategies")
    if not isinstance(strategies, dict):
        errors.append("RUNTIME_STRATEGIES_MUST_BE_OBJECT")
        strategies = {}
    for name in REQUIRED_STRATEGIES:
        item = strategies.get(name)
        if item is None:
            blockers.append(f"RUNTIME_STRATEGY_MISSING:{name}")
            continue
        if not isinstance(item, dict):
            errors.append(f"RUNTIME_STRATEGY_INVALID:{name}")
            continue
        if item.get("evidence_status") != "CONFIRMED":
            blockers.append(f"RUNTIME_STRATEGY_NOT_CONFIRMED:{name}")
        if not _is_nonempty_string(item.get("mode")):
            errors.append(f"RUNTIME_STRATEGY_MODE_INVALID:{name}")
        refs = item.get("evidence_refs")
        if not isinstance(refs, list) or not refs or any(not _is_nonempty_string(x) for x in refs):
            blockers.append(f"RUNTIME_STRATEGY_EVIDENCE_MISSING:{name}")

    errors = sorted(set(errors))
    blockers = sorted(set(blockers))
    valid = not errors
    ready = valid and not blockers
    return {
        "config_valid": valid,
        "runtime_ready": ready,
        "status": "READY_FOR_RUNTIME_ADAPTER" if ready else ("INVALID" if not valid else "BLOCKED"),
        "errors": errors,
        "blockers": blockers,
        "network_requests_performed": 0,
    }


def runtime_execution_gate(config: Any) -> dict[str, Any]:
    """Fail closed unless every operation and strategy has confirmed evidence."""
    result = validate_runtime_config(config)
    return {
        "allowed": result["runtime_ready"],
        "status": result["status"],
        "errors": result["errors"],
        "blockers": result["blockers"],
        "network_requests_performed": 0,
    }
