"""Build and verify the native, declarative 64 TV .cs3 package.

The package contains data and constrained source declarations only. It never
executes code extracted from an APK and never stores credentials or session secrets.
"""
from __future__ import annotations

import hashlib
import json
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
import stat
from typing import Any
from urllib.parse import urlsplit

FORMAT = "64tv.cs3"
SCHEMA_VERSION = 1
MAX_ENTRIES = 64
MAX_UNCOMPRESSED = 32 * 1024 * 1024
MAX_ENTRY = 8 *  1024 * 1024
CONTENT_DOMAINS = ("categories", "channels", "movies", "series", "seasons", "episodes")
ALLOWED_CONNECTORS = {"REST_JSON", "GRAPHQL_JSON", "M3U", "STATIC_JSON"}
SECRET_KEY = re.compile(r"(authorization|cookie|token|secret|password|api[_-]?key|session)", re.I)


def _json_bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _slug(value: str) -> str:
    result = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-.")
    return (result[:64] or "generated-app")


def _application(report: dict[str, Any], plugin_name: str | None) -> dict[str, Any]:
    apk = report.get("apk") if isinstance(report.get("apk"), dict) else {}
    artifact = report.get("artifact") if isinstance(report.get("artifact"), dict) else {}
    metadata = artifact.get("metadata") if isinstance(artifact.get("metadata"), dict) else {}
    label = plugin_name or apk.get("app_label") or metadata.get("name") or "Analyzed Android App"
    return {
        "package_name": apk.get("package_name"),
        "label": str(label)[:120],
        "version_name": apk.get("version_name"),
        "sha256": apk.get("sha256") if re.fullmatch(r"[a-fA-F0-9]{64}", str(apk.get("sha256", ""))) else None,
        "artifact_kind": artifact.get("kind", "ANDROID_APK" if apk else "UNKNOWN"),
    }


def _domain_evidence(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    summaries = report.get("content_summary") if isinstance(report.get("content_summary"), dict) else {}
    result = {}
    for domain in CONTENT_DOMAINS:
        legacy = domain.upper()
        item = summaries.get(legacy) or summaries.get(domain) or {}
        if not isinstance(item, dict):
            item = {}
        status = str(item.get("status", "UNKNOWN")).upper()
        if status not in {"CONFIRMED", "INFERRED", "UNKNOWN"}:
            status = "UNKNOWN"
        result[domain] = {
            "evidence_status": status,
            "confirmed_count": max(0, int(item.get("confirmed_count", 0) or 0)),
            "inferred_count": max(0, int(item.get("inferred_count", 0) or 0)),
        }
    return result


def _contains_secret(value: Any) -> bool:
    if isinstance(value, dict):
        return any(SECRET_KEY.search(str(key)) or _contains_secret(child) for key, child in value.items())
    if isinstance(value, list):
        return any(_contains_secret(child) for child in value)
    if isinstance(value, str):
        parsed = urlsplit(value)
        return bool(parsed.query and any(SECRET_KEY.search(key) for key, _ in __import__("urllib.parse", fromlist=["parse_qsl"]).parse_qsl(parsed.query, keep_blank_values=True)))
    return False


def _safe_records(report: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    raw = report.get("catalog") if isinstance(report.get("catalog"), dict) else {}
    catalog = {}
    for domain in CONTENT_DOMAINS:
        records = raw.get(domain, [])
        if not isinstance(records, list):
            raise ValueError(f"catalog.{domain} must be an array")
        clean = []
        for record in records[:10000]:
            if not isinstance(record, dict):
                raise ValueError(f"catalog.{domain} entries must be objects")
            if _contains_secret(record):
                raise ValueError("Catalog records must not contain credential or session fields")
            clean.append(record)
        catalog[domain] = clean
    return catalog


def _safe_source_adapter(report: dict[str, Any]) -> dict[str, Any]:
    raw = report.get("source_adapter") if isinstance(report.get("source_adapter"), dict) else {}
    operations = raw.get("operations", [])
    if not isinstance(operations, list):
        raise ValueError("source_adapter.operations must be an array")
    clean = []
    for operation in operations[:100]:
        if not isinstance(operation, dict):
            raise ValueError("Source operations must be objects")
        if _contains_secret(operation):
            raise ValueError("Source operations must not contain credentials or secret fields")
        status = str(operation.get("evidence_status", "UNKNOWN")).upper()
        connector = str(operation.get("connector", "")).upper()
        endpoint = str(operation.get("endpoint", ""))
        parsed = urlsplit(endpoint)
        if status != "CONFIRMED":
            continue
        if connector not in ALLOWED_CONNECTORS:
            raise ValueError("Unsupported source connector")
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("Confirmed source endpoint must be a clean HTTPS URL without query, credentials, or fragment")
        method = str(operation.get("method", "GET")).upper()
        if method not in {"GET", "POST"}:
            raise ValueError("Only GET and POST source declarations are supported")
        clean.append({
            "id": str(operation.get("id", ""))[:80],
            "capability": str(operation.get("capability", ""))[:40],
            "connector": connector,
            "method": method,
            "endpoint": endpoint,
            "evidence_status": "CONFIRMED",
            "auth_mode": "USER_SESSION_REQUIRED" if operation.get("auth_mode") == "USER_SESSION_REQUIRED" else "NONE",
            "refresh": "ON_DEMAND",
        })
    return {"operations": clean, "policy": "NO_EMBEDDED_CREDENTIALS; USER SESSION MUST BE PROVIDED BY HOST APP"}


def _evidence(report: dict[str, Any]) -> dict[str, Any]:
    findings = report.get("findings", [])
    items = []
    for finding in (findings[:5000] if isinstance(findings, list) else []):
        if not isinstance(finding, dict):
            continue
        confidence = str(finding.get("confidence", "UNKNOWN")).upper()
        if confidence not in {"CONFIRMED", "INFERRED", "UNKNOWN"}:
            confidence = "UNKNOWN"
        # Deliberately omit snippets, endpoint values, headers, parameters and arbitrary metadata.
        items.append({
            "domain": str(finding.get("domain", "UNKNOWN"))[:80],
            "title": str(finding.get("title", ""))[:160],
            "confidence": confidence,
            "engine": str(finding.get("engine", "UNKNOWN"))[:80],
        })
    return {
        "findings": items,
        "limitations": [
            "Static APK findings are leads, not proof of live API or playback behavior.",
            "No credentials, cookies, tokens, private headers, or executable APK code are included.",
            "Playback is available only when a supported source operation is independently confirmed.",
        ],
    }


def _status(catalog: dict[str, list], source: dict[str, Any]) -> str:
    has_catalog = any(catalog.values())
    has_sources = bool(source["operations"])
    if has_catalog and has_sources:
        return "READY"
    if has_catalog or has_sources:
        return "PARTIAL"
    return "BLOCKED"


def build_64tv_package(report: dict[str, Any], output_path: str | Path, plugin_name: str | None = None) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise ValueError("Analysis report must be a JSON object")
    application = _application(report, plugin_name)
    catalog = _safe_records(report)
    source = _safe_source_adapter(report)
    status = _status(catalog, source)
    entries: dict[str, bytes] = {
        "catalog.json": _json_bytes({"schema_version": SCHEMA_VERSION, "items": catalog}),
        "source_adapter.json": _json_bytes({"schema_version": SCHEMA_VERSION, **source}),
        "evidence.json": _json_bytes(_evidence(report)),
    }
    manifest = {
        "format": FORMAT,
        "schema_version": SCHEMA_VERSION,
        "plugin": {"id": _slug(application["label"]).lower(), "name": application["label"], "version": 1},
        "source_application": application,
        "generation_status": status,
        "content_domains": _domain_evidence(report),
        "files": [{"path": name, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()} for name, data in sorted(entries.items())],
        "runtime_policy": {
            "executable_code": False,
            "host_player": "64TV_INTERNAL_PLAYER",
            "credentials_embedded": False,
            "unsupported_operations": "DISABLED",
        },
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    entries["manifest.json"] = _json_bytes(manifest)
    destination = Path(output_path)
    if destination.suffix.lower() != ".cs3":
        destination.mkdir(parents=True, exist_ok=True)
        destination = destination / (_slug(application["label"]) + ".cs3")
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in sorted(entries.items()):
            archive.writestr(name, data)
    verification = verify_64tv_package(destination)
    if not verification["valid"]:
        destination.unlink(missing_ok=True)
        raise ValueError("Generated package failed integrity verification")
    return {"package": str(destination), "format": FORMAT, "generation_status": status, "entry_count": len(entries), "sha256": hashlib.sha256(destination.read_bytes()).hexdigest(), "verification": verification}


def verify_64tv_package(path: str | Path) -> dict[str, Any]:
    errors = []
    try:
        with zipfile.ZipFile(path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_ENTRIES:
                return {"valid": False, "errors": ["ENTRY_COUNT_LIMIT"]}
            names = [item.filename for item in infos]
            if len(names) != len(set(names)):
                errors.append("DUPLICATE_PATH")
            total = 0
            data = {}
            for info in infos:
                pure = PurePosixPath(info.filename)
                if pure.is_absolute() or PureWindowsPath(info.filename).is_absolute() or ".." in pure.parts or "\\" in info.filename or ":" in pure.parts[0] or stat.S_ISLNK(info.external_attr >> 16) or info.is_dir():
                    errors.append("UNSAFE_PATH")
                    continue
                if info.file_size > MAX_ENTRY:
                    errors.append("ENTRY_SIZE_LIMIT")
                    continue
                total += info.file_size
                if total > MAX_UNCOMPRESSED:
                    errors.append("TOTAL_SIZE_LIMIT")
                    break
                data[info.filename] = archive.read(info)
            required = {"manifest.json", "catalog.json", "source_adapter.json", "evidence.json"}
            if not required.issubset(data):
                errors.append("REQUIRED_FILE_MISSING")
            if errors:
                return {"valid": False, "errors": sorted(set(errors))}
            manifest = json.loads(data["manifest.json"].decode("utf-8"))
            if manifest.get("format") != FORMAT or manifest.get("schema_version") != SCHEMA_VERSION:
                errors.append("FORMAT_OR_SCHEMA_MISMATCH")
            manifest_files = manifest.get("files", [])
            if not isinstance(manifest_files, list):
                errors.append("INVALID_MANIFEST_FILES")
                manifest_files = []
            expected = {}
            for entry in manifest_files:
                if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                    errors.append("INVALID_MANIFEST_ENTRY")
                    continue
                if entry["path"] in expected:
                    errors.append("DUPLICATE_MANIFEST_PATH")
                expected[entry["path"]] = entry
            for name, entry in expected.items():
                if name not in data:
                    errors.append("MANIFEST_FILE_MISSING:" + name)
                elif len(data[name]) != entry.get("size"):
                    errors.append("SIZE_MISMATCH:" + name)
                elif hashlib.sha256(data[name]).hexdigest() != entry.get("sha256"):
                    errors.append("HASH_MISMATCH:" + name)
            if set(expected) != (set(data) - {"manifest.json"}):
                errors.append("MANIFEST_FILE_SET_MISMATCH")
            json.loads(data["catalog.json"].decode("utf-8"))
            json.loads(data["source_adapter.json"].decode("utf-8"))
            json.loads(data["evidence.json"].decode("utf-8"))
    except (OSError, zipfile.BadZipFile, RuntimeError, KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        errors.append("PACKAGE_READ_ERROR:" + type(exc).__name__)
    return {"valid": not errors, "errors": errors}
