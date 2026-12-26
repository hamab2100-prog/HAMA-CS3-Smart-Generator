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


def _source_line_number(content: str, offset: int) -> int:
    """Return a 1-based source line for a character offset."""
    return content.count("\n", 0, max(0, offset)) + 1


def _prioritize_application_sources(
    java_files: List[Path],
    sources_root: Path,
    target_classes: List[str],
) -> List[Path]:
    """Prioritize classes discovered from this APK; never assume a vendor package."""
    targets = {
        value.replace(".", "/").strip("/")
        for value in target_classes
        if isinstance(value, str) and value.strip() and "." in value
    }
    target_packages = {value.rpartition("/")[0] for value in targets if "/" in value}
    matched: List[Path] = []
    for candidate in java_files:
        relative = candidate.relative_to(sources_root).as_posix()
        class_path = relative.removesuffix(".java")
        if any(
            class_path == target or class_path.startswith(target + "$")
            for target in targets
        ) or any(
            package and (class_path == package or class_path.startswith(package + "/"))
            for package in target_packages
        ):
            matched.append(candidate)
    # With no structural targets, scan all decompiled sources instead of guessing.
    return sorted(matched or java_files)


def _has_explicit_okhttp_transport_callsite(content: str) -> bool:
    """Require concrete OkHttp Call creation or typed Call execution evidence."""
    has_okhttp = bool(re.search(r"\b(?:okhttp3|OkHttpClient|OkHttp)\b", content))
    if not has_okhttp:
        return False
    if re.search(r"\.newCall\s*\(", content):
        return True
    has_typed_call = bool(re.search(r"\b(?:okhttp3\.)?Call\s+[A-Za-z_$][\w$]*", content))
    return has_typed_call and bool(re.search(r"\.\s*(?:execute|enqueue)\s*\(", content))


def _external_media_intent_candidate(content: str) -> bool:
    """Recognize a conservative static candidate, never a confirmed playback fact.

    Requiring VIEW + activity dispatch + an explicit audio/video MIME type avoids
    classifying ordinary share, login, browser, and navigation intents as players.
    """
    view_action = bool(re.search(
        r"Intent\.ACTION_VIEW|android\.intent\.action\.VIEW", content
    ))
    dispatch = bool(re.search(r"\bstartActivity(?:ForResult)?\s*\(", content))
    media_type = bool(re.search(
        r"(?:video|audio)/(?:\*|[A-Za-z0-9.+-]+)", content, re.I
    ))
    uri_handoff = bool(re.search(
        r"\.\s*(?:setData|setDataAndType)\s*\(", content
    ) or re.search(r"\bUri\.parse\s*\(", content))
    return view_action and dispatch and media_type and uri_handoff


def _webview_media_candidate(content: str) -> bool:
    """Recognize a narrow WebView media-resource interception candidate.

    WebView presence alone is not enough: require a WebViewClient interception
    callsite, a WebResourceResponse construction, and explicit media evidence.
    """
    webview_interception = (
        "WebViewClient" in content
        and bool(re.search(r"(?:\.|\b)shouldInterceptRequest\s*\(", content))
    )
    response_construction = bool(re.search(r"(?:new\s+)?WebResourceResponse\s*\(", content))
    media_evidence = bool(re.search(
        r"(?:video|audio)/(?:\*|[A-Za-z0-9.+-]+)|\.m3u8\b|\.mpd\b|"
        r"application/x-mpegURL|application/dash\+xml",
        content,
        re.I,
    ))
    return webview_interception and response_construction and media_evidence


def _custom_media_pipeline_candidate(content: str) -> bool:
    """Require linked native extractor, decoder configuration, and render surface."""
    has_extractor = (
        "MediaExtractor" in content
        and bool(re.search(r"\.\s*setDataSource\s*\(", content))
    )
    has_decoder = (
        "MediaCodec" in content
        and bool(re.search(
            r"MediaCodec\s*\.\s*createDecoderByType\s*\(|\.\s*configure\s*\(",
            content,
        ))
    )
    has_surface = bool(re.search(r"\bSurface(?:Holder)?\b", content))
    return has_extractor and has_decoder and has_surface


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
        # One whole-APK pass is intentional: repeated --single-class invocations
        # into the same output directory can overwrite earlier class output. Keep
        # the expensive decompilation bounded by timeout and cap evidence scanning.
        use_broad_fallback = True
        started = time.monotonic()
        rc = 0
        out_parts: List[str] = []
        err_parts: List[str] = []
        elapsed_ms = 0
        try:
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

        java_files = sorted(sources_root.rglob("*.java"))
        # Prefer classes discovered by structural analysis of this APK. No
        # application/vendor package is hard-coded; without targets, scan all.
        scan_files = _prioritize_application_sources(
            java_files, sources_root, class_targets
        )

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
                architecture_markers.append(("webview_request_interception", "WebView request interception is implemented in this app class.", "shouldInterceptRequest"))
            if _has_explicit_okhttp_transport_callsite(content):
                token = "newCall" if re.search(r"\.newCall\s*\(", content) else "execute"
                architecture_markers.append(("http_transport", "An explicit OkHttp Call creation/execution site is present in this app class.", token))
            if "FirebaseFirestore" in content or "FirebaseDatabase" in content:
                token = "FirebaseFirestore" if "FirebaseFirestore" in content else "FirebaseDatabase"
                architecture_markers.append(("remote_configuration", "A Firebase-backed remote configuration/data dependency is referenced.", token))
            if "SharedPreferences" in content and ("getString(" in content or "putString(" in content):
                token = "SharedPreferences"
                architecture_markers.append(("local_configuration_storage", "Application configuration is read from or written to local preferences.", token))
            if "System.loadLibrary(" in content and re.search(r"native\s+\w+", content):
                architecture_markers.append(("native_runtime_boundary", "A native library and native method boundary is present; its internal behavior is not inferred.", "System.loadLibrary"))
            json_fields = sorted(set(re.findall(
                r"\.getString\(\s*['\"]([A-Za-z0-9_]{1,48})['\"]\s*\)",
                content
            )))
            if "JSONObject" in content and ("getJSONArray(" in content or json_fields):
                token = "JSONObject"
                architecture_markers.append(("json_content_mapping", "JSON response parsing is present; observed field names: " + ", ".join(json_fields[:20]), token))
            if _custom_media_pipeline_candidate(content) and len(raw_signals) < 400:
                token_match = re.search(r"MediaCodec|MediaExtractor", content)
                token_index = token_match.start() if token_match else 0
                raw_signals.append({
                    "engine": self.name,
                    "kind": "custom_player_handoff_candidate",
                    "confidence": "INFERRED",
                    "file": f"sources/{rel}",
                    "line": _source_line_number(content, token_index),
                    "symbol": f"{class_sym}::custom_media_pipeline_candidate",
                    "text": redact_text(
                        "A class contains linked MediaExtractor data-source, MediaCodec decoder, "
                        "and rendering-surface indicators; a custom native media pipeline is a candidate only."
                    ),
                })
            if _webview_media_candidate(content) and len(raw_signals) < 400:
                token_match = re.search(r"(?:\.|\b)shouldInterceptRequest\s*\(", content)
                token_index = token_match.start() if token_match else 0
                raw_signals.append({
                    "engine": self.name,
                    "kind": "webview_media_handoff_candidate",
                    "confidence": "INFERRED",
                    "file": f"sources/{rel}",
                    "line": _source_line_number(content, token_index),
                    "symbol": f"{class_sym}::webview_media_interception_candidate",
                    "text": redact_text(
                        "A WebViewClient interception callsite constructs a WebResourceResponse "
                        "and references an explicit media type/format; WebView media handling is a candidate only."
                    ),
                })
            if _external_media_intent_candidate(content) and len(raw_signals) < 400:
                token_match = re.search(r"Intent\.ACTION_VIEW|android\.intent\.action\.VIEW", content)
                token_index = token_match.start() if token_match else 0
                raw_signals.append({
                    "engine": self.name,
                    "kind": "playback_handoff_candidate",
                    "confidence": "INFERRED",
                    "file": f"sources/{rel}",
                    "line": _source_line_number(content, token_index),
                    "symbol": f"{class_sym}::external_media_intent_candidate",
                    "text": redact_text(
                        "An app class contains a VIEW intent, activity dispatch, URI handoff, "
                        "and explicit audio/video MIME type; external playback is a static candidate only."
                    ),
                })
            for marker, detail, token in architecture_markers:
                if len(raw_signals) >= 400:
                    break
                token_index = content.find(token)
                source_line = content.count("\n", 0, token_index) + 1 if token_index >= 0 else None
                raw_signals.append({
                    "engine": self.name,
                    "kind": "application_architecture",
                    "confidence": "CONFIRMED",
                    "file": f"sources/{rel}",
                    "line": source_line,
                    "symbol": f"{class_sym}::{marker}",
                    "text": redact_text(detail),
                })
            if matches:
                discovered_classes.append(class_sym)
                for match in matches[:6]:
                    if len(raw_signals) >= 400:
                        break
                    match_obj = re.search(r"\b" + re.escape(match) + r"\b", content)
                    source_line = _source_line_number(content, match_obj.start()) if match_obj else None
                    raw_signals.append(
                        {
                            "engine": self.name,
                            "kind": "jadx_symbol",
                            "confidence": "CONFIRMED",
                            "file": f"sources/{rel}",
                            "line": source_line,
                            "symbol": f"{class_sym}::{match}",
                            "text": redact_text(f"Symbol '{match}' referenced in decompiled class {class_sym}"),
                        }
                    )

        notes: List[str] = []
        if rc != 0:
            notes.append("JADX finished with partial warnings/errors; inspect individual class coverage.")
        if use_broad_fallback:
            notes.append("JADX used one bounded whole-APK pass to avoid per-class output overwrites and improve coverage of obfuscated application packages.")

        return EngineOutput(
            run=EngineRun(
                engine=self.name,
                version=version,
                status=EngineStatus.PASS,
                stage=self.stage,
                elapsed_ms=elapsed_ms,
                stats={
                    "scanned_java_files": scanned_files,
                    "total_decompiled_java_files": len(java_files),
                    "app_related_java_files": len(app_related),
                    "raw_architecture_signals": sum(1 for item in raw_signals if item.get("kind") == "application_architecture"),
                    "matched_classes": len(discovered_classes),
                    "partial_warnings": rc != 0,
                    "targeted_classes": class_targets,
                    "targeted_class_count": len(class_targets),
                    "broad_fallback_used": use_broad_fallback,
                },
            ),
            raw_signals=raw_signals,
            discovered_classes=discovered_classes[:400],
            incomplete_notes=notes,
        )
