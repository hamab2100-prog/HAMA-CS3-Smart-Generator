from __future__ import annotations
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from analyzer.cs3_package_validator import validate_cs3_package


def make_dex() -> bytes:
    strings = [
        "Ldev/hama/GeneratedPlugin;",
        "Lcom/lagradost/cloudstream3/plugins/Plugin;",
        "Ldev/hama/GeneratedProvider;",
        "Lcom/lagradost/cloudstream3/MainAPI;",
    ]
    string_ids_off = 112
    type_ids_off = string_ids_off + 4 * len(strings)
    class_defs_off = type_ids_off + 4 * len(strings)
    data_off = class_defs_off + 32 * 2
    string_data = bytearray()
    string_offsets = []
    for value in strings:
        string_offsets.append(data_off + len(string_data))
        encoded = value.encode("utf-8")
        string_data.append(len(value))
        string_data.extend(encoded)
        string_data.append(0)
    file_size = data_off + len(string_data)
    dex = bytearray(file_size)
    dex[:8] = b"dex\n035\0"
    struct.pack_into("<I", dex, 32, file_size)
    struct.pack_into("<I", dex, 56, len(strings))
    struct.pack_into("<I", dex, 60, string_ids_off)
    struct.pack_into("<I", dex, 64, len(strings))
    struct.pack_into("<I", dex, 68, type_ids_off)
    struct.pack_into("<I", dex, 96, 2)
    struct.pack_into("<I", dex, 100, class_defs_off)
    for index, offset in enumerate(string_offsets):
        struct.pack_into("<I", dex, string_ids_off + index * 4, offset)
        struct.pack_into("<I", dex, type_ids_off + index * 4, index)
    struct.pack_into("<I", dex, class_defs_off, 0)
    struct.pack_into("<I", dex, class_defs_off + 8, 1)
    struct.pack_into("<I", dex, class_defs_off + 32, 2)
    struct.pack_into("<I", dex, class_defs_off + 40, 3)
    dex[data_off:] = string_data
    return bytes(dex)


class Cs3PackageValidatorTests(unittest.TestCase):
    def test_accepts_package_with_plugin_and_mainapi_class_hierarchy(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "fixture.cs3"
            with zipfile.ZipFile(package, "w") as archive:
                archive.writestr("manifest.json", json.dumps({
                    "pluginClassName": "dev.hama.GeneratedPlugin",
                    "name": "Fixture",
                    "version": 1,
                    "requiresResources": False,
                }))
                archive.writestr("classes.dex", make_dex())
            result = validate_cs3_package(package)
            self.assertTrue(result["valid"])
            self.assertEqual(result["status"], "VALID_CS3_STRUCTURE")
            self.assertFalse(result["runtime_verified"])

    def test_rejects_plugin_class_that_does_not_extend_cloudstream_plugin(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "fixture.cs3"
            dex = bytearray(make_dex())
            struct.pack_into("<I", dex, 144 + 8, 3)
            with zipfile.ZipFile(package, "w") as archive:
                archive.writestr("manifest.json", json.dumps({
                    "pluginClassName": "dev.hama.GeneratedPlugin",
                    "name": "Fixture", "version": 1, "requiresResources": False,
                }))
                archive.writestr("classes.dex", dex)
            result = validate_cs3_package(package)
            self.assertFalse(result["valid"])
            self.assertIn("PLUGIN_CLASS_DOES_NOT_EXTEND_CLOUDSTREAM_PLUGIN", result["errors"])

    def test_rejects_missing_dex(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "fixture.cs3"
            with zipfile.ZipFile(package, "w") as archive:
                archive.writestr("manifest.json", json.dumps({
                    "pluginClassName": "dev.hama.GeneratedPlugin",
                    "name": "Fixture", "version": 1, "requiresResources": False,
                }))
            result = validate_cs3_package(package)
            self.assertFalse(result["valid"])
            self.assertIn("DEX_MISSING", result["errors"])


if __name__ == "__main__":
    unittest.main()
