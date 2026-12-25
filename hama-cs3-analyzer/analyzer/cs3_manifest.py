"""Verify generated CS3 artifact manifests and file integrity."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def verify_generation_manifest(manifest_path: str | Path) -> dict[str, Any]:
    path = Path(manifest_path)
    errors: list[str] = []
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        return {"valid": False, "errors": ["MANIFEST_UNREADABLE"], "verified_files": 0}
    except json.JSONDecodeError:
        return {"valid": False, "errors": ["MANIFEST_INVALID_JSON"], "verified_files": 0}

    if not isinstance(manifest, dict):
        return {"valid": False, "errors": ["MANIFEST_MUST_BE_OBJECT"], "verified_files": 0}
    if type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != 1:
        errors.append("MANIFEST_SCHEMA_UNSUPPORTED")
    if manifest.get("generator") != "HAMA CS3 Smart Generator":
        errors.append("MANIFEST_GENERATOR_INVALID")
    if manifest.get("artifact_type") != "CLOUDSTREAM_CS3_STARTER_SCAFFOLD":
        errors.append("MANIFEST_ARTIFACT_TYPE_INVALID")
    entries = manifest.get("files")
    if not isinstance(entries, list) or not entries:
        errors.append("MANIFEST_FILES_INVALID")
        entries = []

    root = path.parent.resolve()
    seen: set[str] = set()
    verified = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"MANIFEST_ENTRY_INVALID:{index}")
            continue
        relative = entry.get("path")
        size = entry.get("size_bytes")
        digest = entry.get("sha256")
        if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
            errors.append(f"MANIFEST_PATH_INVALID:{index}")
            continue
        candidate = (root / relative).resolve()
        if not candidate.is_relative_to(root):
            errors.append(f"MANIFEST_PATH_ESCAPES_ROOT:{index}")
            continue
        if relative in seen:
            errors.append(f"MANIFEST_PATH_DUPLICATE:{index}")
            continue
        seen.add(relative)
        if type(size) is not int or size < 0:
            errors.append(f"MANIFEST_SIZE_INVALID:{index}")
            continue
        if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            errors.append(f"MANIFEST_SHA256_INVALID:{index}")
            continue
        try:
            raw = candidate.read_bytes()
        except OSError:
            errors.append(f"MANIFEST_FILE_MISSING:{relative}")
            continue
        if len(raw) != size:
            errors.append(f"MANIFEST_SIZE_MISMATCH:{relative}")
            continue
        if hashlib.sha256(raw).hexdigest() != digest:
            errors.append(f"MANIFEST_SHA256_MISMATCH:{relative}")
            continue
        verified += 1

    errors = sorted(set(errors))
    return {
        "valid": not errors and verified == len(entries),
        "status": "VERIFIED" if not errors and verified == len(entries) else "INVALID",
        "verified_files": verified,
        "declared_files": len(entries),
        "errors": errors,
    }
