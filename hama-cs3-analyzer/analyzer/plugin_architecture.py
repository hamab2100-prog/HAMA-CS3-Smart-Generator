"""Generic Cloudstream plugin architecture contract inspired by verified CS3 structure."""
from __future__ import annotations

from typing import Any

from analyzer.playback_architecture import build_playback_architecture

SCHEMA = "hama.cs3.plugin-architecture/v1"

ENTRY_POINT = {
    "base_type": "com.lagradost.cloudstream3.plugins.Plugin",
    "lifecycle_method": "load",
    "lifecycle_parameter": "android.content.Context",
    "registration_call": "registerMainAPI",
}
PROVIDER = {
    "base_type": "com.lagradost.cloudstream3.MainAPI",
    "required_hooks": {
        "main_page": "getMainPage",
        "search": "search",
        "details": "load",
        "playback": "loadLinks",
        "supported_types": "getSupportedTypes",
        "provider_name": "getName",
        "provider_url": "getMainUrl",
    },
}
CONTENT_TYPES = [
    "MOVIE", "TV_SERIES", "ANIME", "LIVE",
]
DATA_MODELS = [
    "MediaItem", "Category", "Season", "Episode", "PlaybackSource", "Subtitle",
]
ENGINES = [
    {"id": "apk_unpacker", "responsibility": "Validate APK archive, multidex layout, manifest, resources, and native libraries"},
    {"id": "dex_semantic_analyzer", "responsibility": "Resolve class inheritance, declared methods, and bounded call relationships"},
    {"id": "webview_network_bridge", "responsibility": "Identify WebView interception and HTTP transport boundaries without inventing requests"},
    {"id": "native_runtime_boundary", "responsibility": "Detect JNI dependencies and block unsupported native-only behavior"},
    {"id": "evidence_correlator", "responsibility": "Join source, DEX, manifest, and request evidence with provenance"},
    {"id": "plugin_lifecycle", "responsibility": "Plugin entry point and MainAPI registration"},
    {"id": "provider_operations", "responsibility": "Home, categories, search, details and episodes"},
    {"id": "content_models", "responsibility": "Typed media, season, episode and category mapping"},
    {"id": "network_session", "responsibility": "Evidence-backed HTTP transport, session and authorization adapters"},
    {"id": "playback_resolution", "responsibility": "Playback URL, headers, subtitles and extractor handoff"},
    {"id": "dex_packager", "responsibility": "Compile Kotlin to DEX and package Cloudstream manifest"},
    {"id": "compatibility_validator", "responsibility": "Validate manifest, entry class, provider hooks and DEX"},
]


def build_plugin_architecture(report: dict[str, Any]) -> dict[str, Any]:
    """Describe the generic plugin shape without copying app-specific secrets or endpoints."""
    apk = report.get("apk") if isinstance(report, dict) else {}
    findings = report.get("findings", []) if isinstance(report, dict) else []
    playback_architecture = build_playback_architecture(report)
    architecture_findings = [
        item for item in findings
        if isinstance(item, dict)
        and (item.get("metadata") or {}).get("signal_kind") == "application_architecture"
    ]
    architecture_markers = {
        str((item.get("evidence") or [{}])[0].get("symbol", "")).rsplit("::", 1)[-1]
        for item in architecture_findings
    }
    observed_architecture = [
        {
            "domain": str(item.get("domain", "UNKNOWN")),
            "title": str(item.get("title", ""))[:180],
            "detail": str(item.get("detail", ""))[:500],
            "evidence_file": str((item.get("evidence") or [{}])[0].get("file_path", ""))[:240],
        }
        for item in architecture_findings[:30]
    ]
    return {
        "schema": SCHEMA,
        "reference_pattern": "Cloudstream Plugin -> load(Context) -> registerMainAPI(MainAPI)",
        "source_application": {
            "package_name": (apk or {}).get("package_name"),
            "label": (apk or {}).get("app_label"),
        },
        "entry_point": {**ENTRY_POINT, "implementation_status": "GENERATED"},
        "provider": {
            **PROVIDER,
            "implementation_status": "GENERATED_INTERFACE",
            "runtime_status": "BLOCKED_UNTIL_APP_SPECIFIC_EVIDENCE",
        },
        "content_types": list(CONTENT_TYPES),
        "data_models": list(DATA_MODELS),
        "observed_application_architecture": observed_architecture,
        "playback_architecture": playback_architecture,
        "engines": [dict(item) for item in ENGINES],
        "runtime_requirements": {
            "network_operations": "CONFIRMED_EVIDENCE_ONLY",
            "native_bridge": "REQUIRED_WHEN_NATIVE_RUNTIME_BOUNDARY_IS_DETECTED",
            "webview_transport": "MODEL_ONLY_WHEN_REQUEST_AND_RESPONSE_BEHAVIOR_IS_CONFIRMED",
            "webview_request_interception_detected": "webview_request_interception" in architecture_markers,
            "native_runtime_boundary_detected": "native_runtime_boundary" in architecture_markers,
            "remote_configuration_detected": "remote_configuration" in architecture_markers,
            "http_transport_detected": "http_transport" in architecture_markers,
            "json_content_mapping_detected": "json_content_mapping" in architecture_markers,
            "authentication": "APP_SPECIFIC_ADAPTER_REQUIRED",
            "session_storage": "SECURE_HOST_STORAGE_REQUIRED",
            "playback": "RESOLVER_OR_EXTRACTOR_EVIDENCE_REQUIRED",
            "unknown_behavior": "BLOCKED_NOT_GUESSED",
        },
        "package_contract": {
            "archive": "ZIP",
            "required_files": ["manifest.json", "classes.dex"],
            "manifest_fields": ["pluginClassName", "name", "version", "requiresResources"],
            "entry_class_must_extend": ENTRY_POINT["base_type"],
            "provider_must_extend": PROVIDER["base_type"],
        },
        "evidence_policy": "Static symbols describe leads; they do not authorize live requests or prove runtime behavior.",
    }
