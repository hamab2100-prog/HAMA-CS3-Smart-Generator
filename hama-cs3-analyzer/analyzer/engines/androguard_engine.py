"""Engine 3: Androguard v4.x DEX & Manifest structural analysis wrapper."""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path
from typing import Dict, List, Optional

from analyzer.engines.base import AnalyzerEngine, EngineOutput
from analyzer.models import EngineRun, EngineStatus
from analyzer.redactor import redact_text

_LIB_HINTS = {
    "okhttp3": "OkHttp3",
    "retrofit2": "Retrofit2",
    "com/google/android/exoplayer2": "ExoPlayer2",
    "androidx/media3": "AndroidX Media3",
    "com/android/volley": "Volley",
    "io/ktor": "Ktor Client",
    "androidx/room": "AndroidX Room",
    "io/realm": "Realm",
    "com/google/gson": "Gson",
    "kotlinx/serialization": "Kotlinx Serialization",
    "com/squareup/moshi": "Moshi",
    "org/jsoup": "Jsoup",
}


class AndroguardEngine(AnalyzerEngine):
    name = "ANDROGUARD"
    stage = "B_STRUCTURAL_ANALYSIS"

    def detect_version(self) -> Optional[str]:
        if importlib.util.find_spec("androguard") is None:
            return None
        try:
            import androguard  # type: ignore

            return getattr(androguard, "__version__", "installed")
        except Exception:
            return None

    def analyze(
        self,
        apk_path: Path,
        work_dir: Path,
        *,
        timeout_seconds: int = 180,
        target_packages: Optional[List[str]] = None,
    ) -> EngineOutput:
        version = self.detect_version()
        if not version:
            return self.unavailable_output("Python package 'androguard' is not installed in this environment.")

        start = time.monotonic()
        try:
            # Androguard's default Loguru verbosity can emit enormous per-class
            # traces for production APKs. Keep CI/UI logs bounded while preserving
            # parser exceptions and our structured EngineRun diagnostics.
            try:
                from loguru import logger
                logger.disable("androguard")
            except Exception:
                pass
            from androguard.misc import AnalyzeAPK  # type: ignore

            a, d_list, _dx = AnalyzeAPK(str(apk_path))
        except Exception as ex:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=version,
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    elapsed_ms=int((time.monotonic() - start) * 1000),
                    reason=redact_text(f"Androguard analysis failed: {ex}"),
                ),
                incomplete_notes=["Androguard failed during DEX/Manifest parsing."],
            )

        pkg = a.get_package()
        activities = sorted(set(a.get_activities() or []))
        services = sorted(set(a.get_services() or []))
        receivers = sorted(set(a.get_receivers() or []))
        providers = sorted(set(a.get_providers() or []))
        permissions = sorted(set(a.get_permissions() or []))

        found_libs: set[str] = set()
        discovered_classes: List[str] = []
        raw_signals: List[Dict[str, object]] = []
        app_prefix = f"L{pkg.replace('.', '/')}/" if pkg else ""

        for dex in d_list or []:
            for cls in dex.get_classes():
                cname = cls.get_name()
                for prefix, label in _LIB_HINTS.items():
                    if prefix in cname:
                        found_libs.add(label)
                if app_prefix and cname.startswith(app_prefix):
                    clean = cname[1:-1].replace("/", ".")
                    discovered_classes.append(clean)
                    low = clean.lower()
                    if any(
                        tok in low
                        for tok in (
                            "live", "channel", "movie", "film", "series", "episode",
                            "category", "search", "detail", "player", "stream",
                            "repo", "repository", "api", "service", "model", "database", "dao",
                        )
                    ):
                        raw_signals.append(
                            {
                                "engine": self.name,
                                "kind": "class_name",
                                "confidence": "CONFIRMED",
                                "file": f"dex:{clean.replace('.', '/')}",
                                "symbol": clean,
                                "text": redact_text(f"Class discovered in DEX: {clean}"),
                            }
                        )

        elapsed_ms = int((time.monotonic() - start) * 1000)
        updates: Dict[str, object] = {
            "package_name": pkg,
            "version_name": a.get_androidversion_name(),
            "version_code": a.get_androidversion_code(),
            "app_label": a.get_app_name(),
            "min_sdk": a.get_min_sdk_version(),
            "target_sdk": a.get_target_sdk_version(),
            "activities": activities[:200],
            "services": services[:200],
            "receivers": receivers[:200],
            "providers": providers[:200],
            "permissions": permissions,
            "libraries": sorted(found_libs),
        }
        return EngineOutput(
            run=EngineRun(
                engine=self.name,
                version=version,
                status=EngineStatus.PASS,
                stage=self.stage,
                elapsed_ms=elapsed_ms,
                stats={
                    "classes_in_app_pkg": len(discovered_classes),
                    "libraries_detected": len(found_libs),
                    "activities": len(activities),
                    "services": len(services),
                },
            ),
            metadata_updates=updates,
            raw_signals=raw_signals[:400],
            discovered_packages=[pkg] if pkg else [],
            discovered_classes=discovered_classes[:500],
        )
