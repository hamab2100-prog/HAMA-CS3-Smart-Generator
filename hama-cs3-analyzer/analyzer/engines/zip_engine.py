"""Engine 1: Pure-Python ZIP / APK container analyzer (runs with zero external tools)."""

from __future__ import annotations

import hashlib
import re
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Optional

from analyzer.engines.base import AnalyzerEngine, EngineOutput
from analyzer.envelope import MIN_ZIP_EOCD_BYTES
from analyzer.models import EngineRun, EngineStatus

MAX_UNCOMPRESSED_BYTES = 1500 * 1024 * 1024  # 1.5 GiB Zip-Bomb ceiling
MAX_COMPRESSION_RATIO = 120.0
MAX_ENTRIES = 100_000

_PK_LOCAL_MAGIC = b"PK\x03\x04"
_DEX_RE = re.compile(r"^classes\d*\.dex$")
_SO_RE = re.compile(r"^lib/([^/]+)/([^/]+\.so)$")
_SIGN_RE = re.compile(r"^META-INF/[^/]+\.(RSA|DSA|EC)$", re.IGNORECASE)


class ZipAnalyzerEngine(AnalyzerEngine):
    name = "ZIP_ANALYZER"
    stage = "A_INITIAL_INSPECTION"

    def detect_version(self) -> Optional[str]:
        return "stdlib-zipfile"

    def analyze(
        self,
        apk_path: Path,
        work_dir: Path,
        *,
        timeout_seconds: int = 60,
        target_packages: Optional[List[str]] = None,
    ) -> EngineOutput:
        start = time.monotonic()
        if not apk_path.is_file():
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=self.detect_version(),
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    elapsed_ms=int((time.monotonic() - start) * 1000),
                    reason=f"APK file not found: {apk_path.name}",
                )
            )

        file_size = apk_path.stat().st_size
        if file_size < MIN_ZIP_EOCD_BYTES:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=self.detect_version(),
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    elapsed_ms=int((time.monotonic() - start) * 1000),
                    reason=f"File size ({file_size} bytes) is below minimum ZIP EOCD size ({MIN_ZIP_EOCD_BYTES} bytes).",
                )
            )

        with apk_path.open("rb") as fh:
            magic = fh.read(4)
            fh.seek(0)
            sha = hashlib.sha256()
            for block in iter(lambda: fh.read(1024 * 1024), b""):
                sha.update(block)
        apk_sha256 = sha.hexdigest()

        if magic != _PK_LOCAL_MAGIC:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=self.detect_version(),
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    elapsed_ms=int((time.monotonic() - start) * 1000),
                    reason="Invalid APK signature: missing PK\\x03\\x04 ZIP header after decryption.",
                )
            )

        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ENTRIES:
                    return EngineOutput(
                        run=EngineRun(
                            engine=self.name,
                            version=self.detect_version(),
                            status=EngineStatus.FAIL,
                            stage=self.stage,
                            elapsed_ms=int((time.monotonic() - start) * 1000),
                            reason=f"Zip-Bomb guard triggered: entry count {len(infos)} > {MAX_ENTRIES}.",
                        )
                    )

                total_uncompressed = 0
                dex_files: List[str] = []
                native_abis: set[str] = set()
                native_libs: List[str] = []
                has_manifest = False
                has_resources_arsc = False
                is_signed = False
                json_assets: List[str] = []
                media_hints: List[str] = []

                for info in infos:
                    total_uncompressed += info.file_size
                    if info.compress_size > 0:
                        ratio = info.file_size / info.compress_size
                        if ratio > MAX_COMPRESSION_RATIO and info.file_size > 5 * 1024 * 1024:
                            return EngineOutput(
                                run=EngineRun(
                                    engine=self.name,
                                    version=self.detect_version(),
                                    status=EngineStatus.FAIL,
                                    stage=self.stage,
                                    elapsed_ms=int((time.monotonic() - start) * 1000),
                                    reason=f"Zip-Bomb guard triggered on '{info.filename}' (ratio {ratio:.1f}x).",
                                )
                            )
                    if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                        return EngineOutput(
                            run=EngineRun(
                                engine=self.name,
                                version=self.detect_version(),
                                status=EngineStatus.FAIL,
                                stage=self.stage,
                                elapsed_ms=int((time.monotonic() - start) * 1000),
                                reason="Zip-Bomb guard triggered: total uncompressed bytes exceeded 1.5 GiB.",
                            )
                        )

                    fname = info.filename
                    if fname == "AndroidManifest.xml":
                        has_manifest = True
                    elif fname == "resources.arsc":
                        has_resources_arsc = True
                    elif _DEX_RE.match(fname):
                        dex_files.append(fname)
                    elif _SIGN_RE.match(fname):
                        is_signed = True
                    elif m := _SO_RE.match(fname):
                        native_abis.add(m.group(1))
                        native_libs.append(f"{m.group(1)}/{m.group(2)}")
                    elif fname.startswith("assets/") and fname.lower().endswith(".json"):
                        json_assets.append(fname)

                    low = fname.lower()
                    if any(k in low for k in ("exo", "media3", "vlc", "ffmpeg", "hls", "dash", "player", "iptv", "m3u")):
                        media_hints.append(fname)

                bad_entry = zf.testzip()
                if bad_entry is not None:
                    return EngineOutput(
                        run=EngineRun(
                            engine=self.name,
                            version=self.detect_version(),
                            status=EngineStatus.FAIL,
                            stage=self.stage,
                            elapsed_ms=int((time.monotonic() - start) * 1000),
                            reason=f"Corrupt ZIP entry detected: '{bad_entry}'.",
                        )
                    )
        except zipfile.BadZipFile as ex:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=self.detect_version(),
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    elapsed_ms=int((time.monotonic() - start) * 1000),
                    reason=f"Invalid ZIP archive: {ex}",
                )
            )

        raw_signals: List[Dict[str, object]] = []
        if has_manifest:
            raw_signals.append(
                {
                    "engine": self.name,
                    "kind": "manifest",
                    "confidence": "CONFIRMED",
                    "file": "AndroidManifest.xml",
                    "symbol": "AndroidManifest.xml",
                    "text": "Binary/XML AndroidManifest.xml present in APK archive.",
                }
            )
        for lib in native_libs[:60]:
            raw_signals.append(
                {
                    "engine": self.name,
                    "kind": "native",
                    "confidence": "CONFIRMED",
                    "file": f"lib/{lib}",
                    "symbol": lib,
                    "text": f"Native library detected: {lib}",
                }
            )
        for asset in json_assets[:40]:
            raw_signals.append(
                {
                    "engine": self.name,
                    "kind": "asset_json",
                    "confidence": "INFERRED",
                    "file": asset,
                    "symbol": asset,
                    "text": f"Embedded JSON asset filename detected (contents not assumed public/authorized): {asset}",
                }
            )
        for hint in media_hints[:40]:
            raw_signals.append(
                {
                    "engine": self.name,
                    "kind": "media_hint",
                    "confidence": "INFERRED",
                    "file": hint,
                    "symbol": hint,
                    "text": f"Playback/media-related archive entry detected: {hint}",
                }
            )

        elapsed_ms = int((time.monotonic() - start) * 1000)
        return EngineOutput(
            run=EngineRun(
                engine=self.name,
                version=self.detect_version(),
                status=EngineStatus.PASS,
                stage=self.stage,
                elapsed_ms=elapsed_ms,
                stats={
                    "entry_count": len(infos),
                    "dex_count": len(dex_files),
                    "native_lib_count": len(native_libs),
                    "json_asset_count": len(json_assets),
                    "media_hint_count": len(media_hints),
                    "uncompressed_bytes": total_uncompressed,
                },
            ),
            metadata_updates={
                "sha256": apk_sha256,
                "size_bytes": file_size,
                "dex_count": len(dex_files),
                "native_abis": sorted(native_abis),
                "has_manifest": has_manifest,
                "has_resources_arsc": has_resources_arsc,
                "is_signed": is_signed,
                "entry_count": len(infos),
                "uncompressed_bytes": total_uncompressed,
            },
            raw_signals=raw_signals,
            incomplete_notes=[]
            if has_manifest
            else ["AndroidManifest.xml missing from archive — APK structure may be incomplete or split."],
        )
