"""Engine 1: Pure-Python ZIP / APK container analyzer (runs with zero external tools)."""

from __future__ import annotations

import hashlib
import re
import time
import zipfile
from pathlib import Path
from typing import Dict, List, Optional

from analyzer.engines.base import AnalyzerEngine, EngineOutput
from analyzer.envelope import DEFAULT_MAX_PLAINTEXT_SIZE, MIN_ZIP_EOCD_BYTES
from analyzer.models import EngineRun, EngineStatus

MAX_UNCOMPRESSED_BYTES = 1500 * 1024 * 1024  # 1.5 GiB Zip-Bomb ceiling
MAX_COMPRESSION_RATIO = 120.0
MAX_ENTRIES = 100_000

_PK_LOCAL_MAGIC = b"PK\x03\x04"
_DEX_RE = re.compile(r"^classes\d*\.dex$")
_SO_RE = re.compile(r"^lib/([^/]+)/([^/]+\.so)$")
_SIGN_RE = re.compile(r"^META-INF/[^/]+\.(RSA|DSA|EC)$", re.IGNORECASE)
_V1_SF_RE = re.compile(r"^META-INF/[^/]+\.SF$", re.IGNORECASE)
_V1_MANIFEST = "META-INF/MANIFEST.MF"\n_MEDIA_HINT_RE = re.compile(r"(?:^|[/_.-])(exo|media3|libvlc|vlc|ffmpeg|hls|dash|player|iptv|m3u)(?:$|[/_.-])", re.IGNORECASE)
_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"


def _has_apk_signing_block(apk_path: Path, central_dir_offset: int) -> bool:
    """Detect the v2/v3 signing block structurally; this does not cryptographically verify it."""
    if central_dir_offset < 32:
        return False
    try:
        with apk_path.open("rb") as fh:
            fh.seek(central_dir_offset - 24)
            footer = fh.read(24)
            if len(footer) != 24 or footer[8:] != _APK_SIG_BLOCK_MAGIC:
                return False
            block_size = int.from_bytes(footer[:8], "little")
            block_start = central_dir_offset - block_size - 8
            if block_size < 24 or block_start < 0:
                return False
            fh.seek(block_start)
            first_size = fh.read(8)
            return len(first_size) == 8 and int.from_bytes(first_size, "little") == block_size
    except OSError:
        return False


class ZipAnalyzerEngine(AnalyzerEngine):
    name = "ZIP_ANALYZER"
    stage = "A_INITIAL_INSPECTION"

    def __init__(self, max_file_size_bytes: int = DEFAULT_MAX_PLAINTEXT_SIZE) -> None:
        self.max_file_size_bytes = max_file_size_bytes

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
        if file_size > self.max_file_size_bytes:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=self.detect_version(),
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    elapsed_ms=int((time.monotonic() - start) * 1000),
                    reason=f"APK size ({file_size} bytes) exceeds configured limit ({self.max_file_size_bytes} bytes).",
                )
            )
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
                has_v1_signature = False
                has_v1_sf = False
                has_v1_manifest = False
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
                        has_v1_signature = True
                    elif _V1_SF_RE.match(fname):
                        has_v1_sf = True
                    elif fname.upper() == _V1_MANIFEST:
                        has_v1_manifest = True
                    elif m := _SO_RE.match(fname):
                        native_abis.add(m.group(1))
                        native_libs.append(f"{m.group(1)}/{m.group(2)}")
                    elif fname.startswith("assets/") and fname.lower().endswith(".json"):
                        json_assets.append(fname)

                    low = fname.lower()
                    if any(k in low for k in ("exo", "media3", "vlc", "ffmpeg", "hls", "dash", "player", "iptv", "m3u")):
                        media_hints.append(fname)

                has_v2plus_signing_block = _has_apk_signing_block(apk_path, zf.start_dir)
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
                    "v1_signature_detected": bool(has_v1_signature and has_v1_sf and has_v1_manifest),
                    "v2_v3_signing_block_detected": has_v2plus_signing_block,
                },
            ),
            metadata_updates={
                "sha256": apk_sha256,
                "size_bytes": file_size,
                "dex_count": len(dex_files),
                "native_abis": sorted(native_abis),
                "has_manifest": has_manifest,
                "has_resources_arsc": has_resources_arsc,
                "is_signed": bool((has_v1_signature and has_v1_sf and has_v1_manifest) or has_v2plus_signing_block),
                "entry_count": len(infos),
                "uncompressed_bytes": total_uncompressed,
            },
            raw_signals=raw_signals,
            incomplete_notes=[]
            if has_manifest
            else ["AndroidManifest.xml missing from archive — APK structure may be incomplete or split."],
        )
