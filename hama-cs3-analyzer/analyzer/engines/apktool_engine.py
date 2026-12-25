"""Engine 4: Apktool v3.x Manifest, resources, and Smali disassembly wrapper."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, List, Optional

from analyzer.engines.base import AnalyzerEngine, EngineOutput, find_binary, run_bounded
from analyzer.models import EngineRun, EngineStatus
from analyzer.redactor import redact_text

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_SMALI_FOCUS_RE = re.compile(
    r"(live|channel|iptv|movie|film|series|season|episode|category|search|detail|"
    r"player|exo|media3|hls|m3u8|mpd|dash|stream|repository|apiservice|retrofit)",
    re.IGNORECASE,
)


class ApktoolEngine(AnalyzerEngine):
    name = "APKTOOL"
    stage = "B_STRUCTURAL_ANALYSIS"

    def detect_version(self) -> Optional[str]:
        binary = find_binary("apktool")
        if not binary:
            return None
        try:
            rc, out, err, _ = run_bounded([binary, "--version"], timeout_seconds=15)
            text = (out or err).strip()
            return text.splitlines()[0] if rc == 0 and text else "installed"
        except Exception:
            return None

    def analyze(
        self,
        apk_path: Path,
        work_dir: Path,
        *,
        timeout_seconds: int = 240,
        target_packages: Optional[List[str]] = None,
    ) -> EngineOutput:
        binary = find_binary("apktool")
        if not binary:
            return self.unavailable_output("Binary 'apktool' is not installed in this environment.")

        version = self.detect_version()
        out_dir = work_dir / "apktool_out"
        try:
            rc, out, err, elapsed_ms = run_bounded(
                [binary, "d", "-f", str(apk_path), "-o", str(out_dir)],
                timeout_seconds=timeout_seconds,
            )
        except Exception as ex:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=version,
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    reason=redact_text(f"Apktool execution failed: {ex}"),
                ),
                incomplete_notes=["Apktool decoding failed."],
            )

        if rc != 0:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=version,
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    elapsed_ms=elapsed_ms,
                    reason=redact_text((err or out).strip()[:400]),
                ),
                incomplete_notes=["Apktool returned a non-zero exit code."],
            )

        updates: Dict[str, object] = {}
        raw_signals: List[Dict[str, object]] = []
        discovered_classes: List[str] = []

        manifest_path = out_dir / "AndroidManifest.xml"
        if manifest_path.is_file():
            try:
                tree = ET.parse(manifest_path)
                root = tree.getroot()
                pkg = root.attrib.get("package")
                if pkg:
                    updates["package_name"] = pkg
                app_el = root.find("application")
                if app_el is not None:
                    updates["activities"] = [
                        e.attrib.get(f"{_ANDROID_NS}name", "")
                        for e in app_el.findall("activity")
                        if e.attrib.get(f"{_ANDROID_NS}name")
                    ][:200]
                    updates["services"] = [
                        e.attrib.get(f"{_ANDROID_NS}name", "")
                        for e in app_el.findall("service")
                        if e.attrib.get(f"{_ANDROID_NS}name")
                    ][:200]
                    updates["receivers"] = [
                        e.attrib.get(f"{_ANDROID_NS}name", "")
                        for e in app_el.findall("receiver")
                        if e.attrib.get(f"{_ANDROID_NS}name")
                    ][:200]
                    updates["providers"] = [
                        e.attrib.get(f"{_ANDROID_NS}name", "")
                        for e in app_el.findall("provider")
                        if e.attrib.get(f"{_ANDROID_NS}name")
                    ][:200]
            except ET.ParseError:
                raw_signals.append(
                    {
                        "engine": self.name,
                        "kind": "manifest_error",
                        "confidence": "UNKNOWN",
                        "file": "AndroidManifest.xml",
                        "symbol": "AndroidManifest.xml",
                        "text": "Decoded AndroidManifest.xml could not be parsed cleanly.",
                    }
                )

        # Inspect Smali file paths matching content/network/playback domains (never extracts secrets)
        smali_count = 0
        for smali_file in out_dir.glob("smali*/**/*.smali"):
            smali_count += 1
            rel = smali_file.relative_to(out_dir).as_posix()
            if _SMALI_FOCUS_RE.search(rel):
                if target_packages:
                    if not any(pkg.replace(".", "/") in rel for pkg in target_packages if pkg):
                        continue
                class_sym = rel.split("/", 1)[-1].removesuffix(".smali").replace("/", ".")
                discovered_classes.append(class_sym)
                if len(raw_signals) < 300:
                    raw_signals.append(
                        {
                            "engine": self.name,
                            "kind": "smali_class",
                            "confidence": "CONFIRMED",
                            "file": rel,
                            "symbol": class_sym,
                            "text": redact_text(f"Relevant Smali class found: {class_sym}"),
                        }
                    )

        return EngineOutput(
            run=EngineRun(
                engine=self.name,
                version=version,
                status=EngineStatus.PASS,
                stage=self.stage,
                elapsed_ms=elapsed_ms,
                stats={
                    "smali_files_scanned": smali_count,
                    "focused_smali_classes": len(discovered_classes),
                },
            ),
            metadata_updates=updates,
            raw_signals=raw_signals,
            discovered_packages=[updates["package_name"]] if "package_name" in updates else [],
            discovered_classes=discovered_classes[:400],
        )
