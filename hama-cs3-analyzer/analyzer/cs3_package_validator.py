"""Structural validator for installable Cloudstream CS3 archives."""
from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path
from typing import Any

PLUGIN_BASE = "Lcom/lagradost/cloudstream3/plugins/Plugin;"
PROVIDER_BASE = "Lcom/lagradost/cloudstream3/MainAPI;"


def _dex_classes(data: bytes) -> dict[str, str]:
    def u32(offset: int) -> int:
        if offset < 0 or offset + 4 > len(data):
            raise ValueError("DEX_OFFSET_OUT_OF_BOUNDS")
        return struct.unpack_from("<I", data, offset)[0]

    def u16(offset: int) -> int:
        if offset < 0 or offset + 2 > len(data):
            raise ValueError("DEX_OFFSET_OUT_OF_BOUNDS")
        return struct.unpack_from("<H", data, offset)[0]

    if len(data) < 112 or data[:4] != b"dex\n" or data[7] != 0:
        raise ValueError("DEX_HEADER_INVALID")
    if u32(32) != len(data):
        raise ValueError("DEX_FILE_SIZE_MISMATCH")

    string_count, string_off = u32(56), u32(60)
    type_count, type_off = u32(64), u32(68)
    class_count, class_off = u32(96), u32(100)

    def table(count: int, offset: int, width: int, label: str) -> None:
        if count > 2_000_000 or (
            count and (offset < 112 or offset + count * width > len(data))
        ):
            raise ValueError(f"DEX_{label}_TABLE_INVALID")

    table(string_count, string_off, 4, "STRING_IDS")
    table(type_count, type_off, 4, "TYPE_IDS")
    table(class_count, class_off, 32, "CLASS_DEFS")

    strings: list[str] = []
    for index in range(string_count):
        cursor = u32(string_off + index * 4)
        if cursor < 112 or cursor >= len(data):
            raise ValueError("DEX_STRING_OFFSET_INVALID")
        shift = 0
        utf16_length = 0
        for _ in range(5):
            if cursor >= len(data):
                raise ValueError("DEX_STRING_LENGTH_TRUNCATED")
            byte = data[cursor]
            cursor += 1
            utf16_length |= (byte & 0x7F) << shift
            if byte < 0x80:
                break
            shift += 7
        else:
            raise ValueError("DEX_STRING_LENGTH_INVALID")
        end = data.find(b"\x00", cursor)
        if end < 0:
            raise ValueError("DEX_STRING_UNTERMINATED")
        strings.append(data[cursor:end].decode("utf-8", errors="replace"))
        if utf16_length < 0:
            raise ValueError("DEX_STRING_LENGTH_INVALID")

    types: list[str] = []
    for index in range(type_count):
        string_index = u32(type_off + index * 4)
        if string_index >= len(strings):
            raise ValueError("DEX_TYPE_STRING_INDEX_INVALID")
        types.append(strings[string_index])

    classes: dict[str, str] = {}
    for index in range(class_count):
        offset = class_off + index * 32
        class_index = u32(offset)
        super_index = u32(offset + 8)
        if class_index >= len(types):
            raise ValueError("DEX_CLASS_TYPE_INDEX_INVALID")
        if super_index != 0xFFFFFFFF and super_index >= len(types):
            raise ValueError("DEX_SUPER_TYPE_INDEX_INVALID")
        classes[types[class_index]] = (
            "" if super_index == 0xFFFFFFFF else types[super_index]
        )
    return classes


def validate_cs3_package(package_path: str | Path) -> dict[str, Any]:
    path = Path(package_path)
    errors: list[str] = []
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            if "manifest.json" not in names:
                return {"valid": False, "status": "INVALID", "errors": ["MANIFEST_MISSING"]}
            try:
                manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return {"valid": False, "status": "INVALID", "errors": ["MANIFEST_INVALID"]}
            if not isinstance(manifest, dict):
                return {"valid": False, "status": "INVALID", "errors": ["MANIFEST_NOT_OBJECT"]}

            required = ("pluginClassName", "name", "version", "requiresResources")
            for key in required:
                if key not in manifest:
                    errors.append(f"MANIFEST_FIELD_MISSING:{key}")
            if not isinstance(manifest.get("pluginClassName"), str) or not manifest.get("pluginClassName"):
                errors.append("PLUGIN_CLASS_NAME_INVALID")
            if not isinstance(manifest.get("name"), str) or not manifest.get("name"):
                errors.append("PLUGIN_NAME_INVALID")
            if type(manifest.get("version")) is not int or manifest.get("version") < 1:
                errors.append("PLUGIN_VERSION_INVALID")
            if type(manifest.get("requiresResources")) is not bool:
                errors.append("REQUIRES_RESOURCES_INVALID")

            dex_names = sorted(
                name for name in names
                if name == "classes.dex" or (
                    name.startswith("classes") and name.endswith(".dex")
                )
            )
            if not dex_names:
                errors.append("DEX_MISSING")
            classes: dict[str, str] = {}
            for dex_name in dex_names:
                try:
                    classes.update(_dex_classes(archive.read(dex_name)))
                except ValueError as exc:
                    errors.append(f"{dex_name}:{exc}")

    except (OSError, zipfile.BadZipFile):
        return {"valid": False, "status": "INVALID", "errors": ["PACKAGE_UNREADABLE"]}

    plugin_name = manifest.get("pluginClassName")
    plugin_descriptor = (
        "L" + plugin_name.replace(".", "/").strip("/") + ";"
        if isinstance(plugin_name, str) else ""
    )
    if plugin_descriptor not in classes:
        errors.append("PLUGIN_CLASS_NOT_FOUND_IN_DEX")
    elif classes[plugin_descriptor] != PLUGIN_BASE:
        errors.append("PLUGIN_CLASS_DOES_NOT_EXTEND_CLOUDSTREAM_PLUGIN")

    if PROVIDER_BASE not in classes.values():
        errors.append("MAIN_API_PROVIDER_NOT_FOUND")

    errors = sorted(set(errors))
    valid = not errors
    return {
        "valid": valid,
        "status": "VALID_CS3_STRUCTURE" if valid else "INVALID",
        "manifest": {
            "name": manifest.get("name"),
            "pluginClassName": plugin_name,
            "version": manifest.get("version"),
            "requiresResources": manifest.get("requiresResources"),
        },
        "dex_files": dex_names,
        "defined_classes": len(classes),
        "errors": errors,
        "runtime_verified": False,
    }
