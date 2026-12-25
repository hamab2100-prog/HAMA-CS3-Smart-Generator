"""Engine 2: AAPT2 static metadata & resource inspection wrapper."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

from analyzer.engines.base import AnalyzerEngine, EngineOutput, find_binary, run_bounded
from analyzer.models import EngineRun, EngineStatus
from analyzer.redactor import redact_text

_PKG_RE = re.compile(r"package:\s+name='([^']+)'\s+versionCode='([^']*)'\s+versionName='([^']*)'")
_LABEL_RE = re.compile(r"application-label:'([^']*)'")
_SDK_RE = re.compile(r"sdkVersion:'([^']*)'")
_TARGET_RE = re.compile(r"targetSdkVersion:'([^']*)'")
_PERM_RE = re.compile(r"uses-permission:\s+name='([^']+)'")


class Aapt2Engine(AnalyzerEngine):
    name = "AAPT2"
    stage = "A_INITIAL_INSPECTION"

    def detect_version(self) -> Optional[str]:
        binary = find_binary("aapt2")
        if not binary:
            return None
        try:
            rc, out, err, _ = run_bounded([binary, "version"], timeout_seconds=10)
            text = (out or err).strip()
            return text.splitlines()[0] if rc == 0 and text else "installed"
        except Exception:
            return None

    def analyze(
        self,
        apk_path: Path,
        work_dir: Path,
        *,
        timeout_seconds: int = 60,
        target_packages: Optional[List[str]] = None,
    ) -> EngineOutput:
        binary = find_binary("aapt2")
        if not binary:
            return self.unavailable_output("Binary 'aapt2' is not installed in this environment.")

        version = self.detect_version()
        try:
            rc, out, err, elapsed_ms = run_bounded(
                [binary, "dump", "badging", str(apk_path)],
                timeout_seconds=timeout_seconds,
            )
        except Exception as ex:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=version,
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    reason=redact_text(f"aapt2 execution failed: {ex}"),
                ),
                incomplete_notes=["AAPT2 failed while dumping APK badging."],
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
                incomplete_notes=["AAPT2 returned a non-zero exit code."],
            )

        updates: Dict[str, object] = {}
        permissions: List[str] = []
        raw_signals: List[Dict[str, object]] = []

        if m := _PKG_RE.search(out):
            updates["package_name"] = m.group(1)
            updates["version_code"] = m.group(2)
            updates["version_name"] = m.group(3)
            raw_signals.append(
                {
                    "engine": self.name,
                    "kind": "manifest",
                    "confidence": "CONFIRMED",
                    "file": "AndroidManifest.xml",
                    "symbol": m.group(1),
                    "text": f"Package {m.group(1)} v{m.group(3)} ({m.group(2)}).",
                }
            )
        if m := _LABEL_RE.search(out):
            updates["app_label"] = m.group(1)
        if m := _SDK_RE.search(out):
            updates["min_sdk"] = m.group(1)
        if m := _TARGET_RE.search(out):
            updates["target_sdk"] = m.group(1)
        for pm in _PERM_RE.finditer(out):
            permissions.append(pm.group(1))
        if permissions:
            updates["permissions"] = sorted(set(permissions))

        return EngineOutput(
            run=EngineRun(
                engine=self.name,
                version=version,
                status=EngineStatus.PASS,
                stage=self.stage,
                elapsed_ms=elapsed_ms,
                stats={"permissions_count": len(set(permissions))},
            ),
            metadata_updates=updates,
            raw_signals=raw_signals,
            discovered_packages=[updates["package_name"]] if "package_name" in updates else [],
        )
