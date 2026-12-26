"""Audit decoded Android resources for remote-site configuration clues.

Only resource names, file paths, value classifications, and one-way host fingerprints
are emitted. Raw string values, URLs, credentials, tokens, cookies, and passwords are
never copied into the report.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
SENSITIVE_NAME = re.compile(r"(token|password|passwd|secret|authorization|cookie|session|api[_-]?key|private)", re.I)
CONFIG_NAME = re.compile(
    r"(?:^|[._-])(website|web[_-]?url|site[_-]?url|site|domain|host|base[_-]?url|"
    r"server[_-]?url|endpoint|remote[_-]?config|firebase[_-]?database[_-]?url)(?:$|[._-])",
    re.I,
)
URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.I)
TEXT_EXTENSIONS = {".xml", ".json", ".properties", ".txt", ".html", ".js", ".conf"}


def _safe_name(value: str) -> bool:
    return bool(value) and not SENSITIVE_NAME.search(value)


def _is_config_name(value: str) -> bool:
    return not value.lower().startswith("action_") and bool(CONFIG_NAME.search(value))


def _classify_value(value: str) -> dict[str, Any]:
    urls = URL_RE.findall(value or "")
    hosts: set[str] = set()
    for raw in urls:
        try:
            host = (urlsplit(raw).hostname or "").lower()
            if host:
                hosts.add(hashlib.sha256(host.encode("utf-8")).hexdigest()[:12])
        except ValueError:
            continue
    return {
        "url_literal_present": bool(urls),
        "url_literal_count": len(urls),
        "host_fingerprints": sorted(hosts)[:10],
        "firebase_reference_present": bool(re.search(r"firebase|googleapis\.com", value or "", re.I)),
        "webview_reference_present": bool(re.search(r"webview|loadurl|javascript", value or "", re.I)),
    }


def _walk_json(value: Any, prefix: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            name = f"{prefix}.{key}" if prefix else str(key)
            if _safe_name(str(key)):
                found.append((name, child if isinstance(child, str) else ""))
            found.extend(_walk_json(child, name))
    elif isinstance(value, list):
        for index, child in enumerate(value[:200]):
            found.extend(_walk_json(child, f"{prefix}[{index}]"))
    return found


def _extract_file(path: Path, root: Path) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    rel = path.relative_to(root).as_posix()
    records: list[dict[str, Any]] = []
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return records
    pairs: list[tuple[str, str]] = []

    if suffix == ".xml":
        try:
            tree = ET.fromstring(raw)
            is_manifest = rel == "AndroidManifest.xml"
            for element in tree.iter():
                tag = element.tag.rsplit("}", 1)[-1]
                if is_manifest and tag == "meta-data":
                    name = element.attrib.get(ANDROID_NS + "name", "")
                    value = element.attrib.get(ANDROID_NS + "value", "")
                    if _safe_name(name):
                        pairs.append((name, value))
                elif not is_manifest and tag in {"string", "string-array", "plurals", "item"}:
                    if tag == "item" and element.attrib.get("type") != "string":
                        continue
                    name = element.attrib.get("name", "")
                    if _safe_name(name):
                        pairs.append((name, "".join(element.itertext())))
        except ET.ParseError:
            return records
    elif suffix == ".json":
        try:
            pairs = _walk_json(json.loads(raw))
        except (json.JSONDecodeError, ValueError):
            return records
    elif suffix == ".properties":
        for line in raw.splitlines()[:5000]:
            if "=" in line and not line.lstrip().startswith(("#", "!")):
                key, value = line.split("=", 1)
                if _safe_name(key.strip()):
                    pairs.append((key.strip(), value.strip()))
    elif rel.startswith(("assets/", "res/raw/")):
        pairs = [("file_content", raw)]

    for name, value in pairs[:1000]:
        if not _safe_name(name):
            continue
        classified = _classify_value(value)
        firebase_in_name = bool(re.search(r"firebase", name, re.I))
        if _is_config_name(name) or any(classified.values()) or firebase_in_name:
            records.append({
                "file": rel,
                "resource_name": name[:160],
                "config_key_candidate": _is_config_name(name),
                **classified,
                "firebase_reference_present": classified["firebase_reference_present"] or firebase_in_name,
            })
        if len(records) >= 300:
            break
    return records


def build_audit(root: Path) -> dict[str, Any]:
    files = [
        path for path in root.rglob("*")
        if path.is_file()
        and path.suffix.lower() in TEXT_EXTENSIONS
        and not path.relative_to(root).as_posix().startswith("original/")
    ]
    records: list[dict[str, Any]] = []
    for path in sorted(files):
        records.extend(_extract_file(path, root))
        if len(records) >= 1000:
            records = records[:1000]
            break
    config_keys = sorted({
        item["resource_name"] for item in records if item["config_key_candidate"]
    })
    return {
        "schema": "hama.cs3.apktool-resource-audit/v1",
        "analysis_boundary": "STATIC_RESOURCE_ONLY_NO_APK_EXECUTION",
        "decoded_file_count": len(files),
        "candidate_count": len(records),
        "configuration_key_candidates": config_keys[:200],
        "url_literal_count": sum(item["url_literal_count"] for item in records),
        "firebase_reference_count": sum(item["firebase_reference_present"] for item in records),
        "webview_reference_count": sum(item["webview_reference_present"] for item in records),
        "candidates": records,
        "redaction": "Raw resource values and URL hosts are not emitted; host fingerprints are one-way SHA-256 prefixes.",
        "limitations": [
            "Remote Firebase values fetched at runtime may not exist in the APK resources.",
            "Resource keys and URL presence do not establish API operations or runtime availability.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("decoded_root", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not args.decoded_root.is_dir():
        raise SystemExit(f"Decoded resource directory not found: {args.decoded_root}")
    report = build_audit(args.decoded_root)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "decoded_file_count": report["decoded_file_count"],
        "candidate_count": report["candidate_count"],
        "configuration_key_candidates": report["configuration_key_candidates"],
        "url_literal_count": report["url_literal_count"],
        "output": str(args.out),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
