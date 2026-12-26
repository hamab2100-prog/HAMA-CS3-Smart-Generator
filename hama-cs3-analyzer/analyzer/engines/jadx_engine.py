"""Engine 5: JADX v1.5.x targeted Java/Kotlin decompilation wrapper."""

from __future__ import annotations

import re
import time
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
        class_targets = [c for c in (target_packages or []) if c and "." in c][:60]
        # Small target sets often mean the app's business classes are obfuscated or live
        # outside the manifest package. In that case a bounded broad pass is more useful.
        use_broad_fallback = not class_targets or len(class_targets) <= 12
        started = time.monotonic()
        rc = 0
        out_parts: List[str] = []
        err_parts: List[str] = []
        elapsed_ms = 0
        try:
            if class_targets and not use_broad_fallback:
                # JADX 1.5.x supports one exact class per invocation; target larger known class sets.
                for class_name in class_targets:
                    remaining = timeout_seconds - int(time.monotonic() - started)
                    if remaining <= 0:
                        raise TimeoutError("JADX targeted class budget exhausted.")
                    cmd = [binary, "--single-class", class_name, "-d", str(out_dir), "--no-res", "--threads-count", "2", str(apk_path)]
                    one_rc, one_out, one_err, one_elapsed = run_bounded(cmd, timeout_seconds=min(30, remaining))
                    rc = max(rc, one_rc)
                    out_parts.append(one_out or "")
                    err_parts.append(one_err or "")
                    elapsed_ms += one_elapsed
            else:
                # No class metadata was available: retain a clearly marked broad fallback.
                cmd = [binary, "-d", str(out_dir), "--no-res", "--threads-count", "2", str(apk_path)]
                rc, out, err, elapsed_ms = run_bounded(cmd, timeout_seconds=timeout_seconds)
                out_parts.append(out or "")
                err_parts.append(err or "")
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
        out = "\n".join(out_parts)
        err = "\n".join(err_parts)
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
        target_class_paths = {name.replace(".", "/") for name in class_targets}

        java_files = list(sources_root.rglob("*.java"))
        # JADX may relocate obfuscated app classes outside the manifest package.
        # Prioritize files that belong to the app package or reference its app namespace,
        # so dependency code cannot consume the bounded evidence budget first.
        app_related: list[Path] = []
        for candidate in java_files:
            relative = candidate.relative_to(sources_root).as_posix()
            if relative.startswith("com/t4w/ostora516/"):
                app_related.append(candidate)
                continue
            try:
                candidate_text = candidate.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "com.t4w.ostora516" in candidate_text:
                app_related.append(candidate)
        scan_files = app_related if app_related else java_files

        for java_file in scan_files:
            rel = java_file.relative_to(sources_root).as_posix()
            rel_class = rel.removesuffix(".java")
            if target_class_paths and not use_broad_fallback and not any(rel_class == target or rel_class.startswith(target + "$") for target in target_class_paths):
                continue
            scanned_files += 1
            if scanned_files > 10000:
                break
            try:
                content = java_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            class_sym = rel.removesuffix(".java").replace("/", ".")
            matches = sorted(set(_SOURCE_SIGNAL_RE.findall(content)))
            architecture_markers = []
            if "WebViewClient" in content and "shouldInterceptRequest" in content:
                architecture_markers.append(("webview_request_interception", "WebView request interception is implemented in this app class."))
            if ("OkHttp" in content or "okhttp3" in content) and (
                "newCall" in content or "mo14406" in content or "execute(" in content
            ):
                architecture_markers.append(("http_transport", "An HTTP client call site is present in this app class."))
            if "FirebaseFirestore" in content or "FirebaseDatabase" in content:
                architecture_markers.append(("remote_configuration", "A Firebase-backed remote configuration/data dependency is referenced."))
            if "SharedPreferences" in content and ("getString(" in content or "putString(" in content):
                architecture_markers.append(("local_configuration_storage", "Application configuration is read from or written to local preferences."))
            if "System.loadLibrary(" in content and re.search(r"native\\s+\\w+", content):
                architecture_markers.append(("native_runtime_boundary", "A native library and native method boundary is present; its internal behavior is not inferred."))
            json_fields = sorted(set(re.findall(
                r'\\.getString\\(\\s*["\\']([A-Za-z0-9_]{1,48})["\\']\\s*\\)',
                content
            )))
            if "JSONObject" in content and ("getJSONArray(" in content or json_fields):
                architecture_markers.append(("json_content_mapping", "JSON response parsing is present; observed field names: " + ", ".join(json_fields[:20])))
            for marker, detail in architecture_markers:
                if len(raw_signals) >= 400:
                    break
                raw_signals.append({
                    "engine": self.name,
                    "kind": "application_architecture",
                    "confidence": "CONFIRMED",
                    "file": f"sources/{rel}",
                    "symbol": f"{class_sym}::{marker}",
                    "text": redact_text(detail),
                })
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
        if use_broad_fallback:
            notes.append("JADX used a bounded broad fallback because the structural target set was small or unavailable; this improves coverage for obfuscated application packages.")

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
                    "targeted_classes": class_targets,
                    "targeted_class_count": len(class_targets),
                    "broad_fallback_used": not bool(class_targets),
                },
            ),
            raw_signals=raw_signals,
            discovered_classes=discovered_classes[:400],
            incomplete_notes=notes,
        )
