"""Engine 5: JADX v1.5.x targeted Java/Kotlin decompilation wrapper."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List, Optional

from analyzer.engines.base import AnalyzerEngine, EngineOutput, find_binary, run_bounded
from analyzer.models import EngineRun, EngineStatus
from analyzer.redactor import redact_text

_SOURCE_SIGNAL_RE = re.compile(
    r"\b(ExoPlayer|Media3|HlsMediaSource|DashMediaSource|ProgressiveMediaSource|"
    r"Retrofit|OkHttpClient|RoomDatabase|@GET|@POST|@Query|m3u8|application/x-mpegURL|"
    r"application/dash\+xml|LiveChannel|TvSeries|Episode|Movie|Category|Search)\b"
)


class JadxEngine(AnalyzerEngine):
    name = "JADX"
    stage = "C_TARGETED_DECOMPILATION"

    def detect_version(self) -> Optional[str]:
        binary = find_binary("jadx")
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
        timeout_seconds: int = 300,
        target_packages: Optional[List[str]] = None,
    ) -> EngineOutput:
        binary = find_binary("jadx")
        if not binary:
            return self.unavailable_output("Binary 'jadx' is not installed in this environment.")

        version = self.detect_version()
        out_dir = work_dir / "jadx_out"
        cmd = [binary, "-d", str(out_dir), "--no-res", "--threads-count", "2", str(apk_path)]
        try:
            rc, out, err, elapsed_ms = run_bounded(cmd, timeout_seconds=timeout_seconds)
        except Exception as ex:
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=version,
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    reason=redact_text(f"JADX execution failed: {ex}"),
                ),
                incomplete_notes=["JADX decompilation failed or timed out."],
            )

        # JADX can exit non-zero on partial decompilation errors while still producing useful sources.
        sources_root = out_dir / "sources"
        if not sources_root.is_dir():
            return EngineOutput(
                run=EngineRun(
                    engine=self.name,
                    version=version,
                    status=EngineStatus.FAIL,
                    stage=self.stage,
                    elapsed_ms=elapsed_ms,
                    reason=redact_text((err or out).strip()[:400]),
                ),
                incomplete_notes=["JADX produced no decompiled source directory."],
            )

        raw_signals: List[Dict[str, object]] = []
        discovered_classes: List[str] = []
        scanned_files = 0
        pkg_prefixes = [p.replace(".", "/") for p in (target_packages or []) if p]

        for java_file in sources_root.rglob("*.java"):
            rel = java_file.relative_to(sources_root).as_posix()
            if pkg_prefixes and not any(rel.startswith(pfx) for pfx in pkg_prefixes):
                continue
            scanned_files += 1
            if scanned_files > 1500:
                break
            try:
                content = java_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            class_sym = rel.removesuffix(".java").replace("/", ".")
            matches = sorted(set(_SOURCE_SIGNAL_RE.findall(content)))
            if matches:
                discovered_classes.append(class_sym)
                for match in matches[:6]:
                    if len(raw_signals) >= 400:
                        break
                    raw_signals.append(
                        {
                            "engine": self.name,
                            "kind": "jadx_symbol",
                            "confidence": "CONFIRMED",
                            "file": f"sources/{rel}",
                            "symbol": f"{class_sym}::{match}",
                            "text": redact_text(f"Symbol '{match}' referenced in decompiled class {class_sym}"),
                        }
                    )

        notes: List[str] = []
        if rc != 0:
            notes.append("JADX finished with partial warnings/errors; inspect individual class coverage.")

        return EngineOutput(
            run=EngineRun(
                engine=self.name,
                version=version,
                status=EngineStatus.PASS,
                stage=self.stage,
                elapsed_ms=elapsed_ms,
                stats={
                    "scanned_java_files": scanned_files,
                    "matched_classes": len(discovered_classes),
                    "partial_warnings": rc != 0,
                    "targeted_packages": pkg_prefixes,
                },
            ),
            raw_signals=raw_signals,
            discovered_classes=discovered_classes[:400],
            incomplete_notes=notes,
        )
