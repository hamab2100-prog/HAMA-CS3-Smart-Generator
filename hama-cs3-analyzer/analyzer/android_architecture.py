"""Evidence-bounded Android architecture profiling for universal reports.

This module summarizes structural observations from an existing static APK report.
It never executes an APK, performs network access, or promotes static hints to runtime facts.
"""
from __future__ import annotations

import re
from typing import Any


def _enum_value(value: Any) -> str:
    return str(getattr(value, "value", value) or "").upper()


def _items(value: Any) -> list:
    return value if isinstance(value, list) else []


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, dict):
        return " ".join(_text(v) for v in value.values())
    if isinstance(value, (list, tuple, set)):
        return " ".join(_text(v) for v in value)
    return str(getattr(value, "value", value))


def build_android_architecture_profile(report: dict[str, Any]) -> dict[str, Any]:
    """Create a compact, non-executable architecture profile from a static report.

    Component inventory is structural metadata. Architectural roles are only
    indicated when static findings contain matching signals; otherwise they stay
    UNKNOWN. No endpoint, credential, payload, or raw source excerpt is emitted.
    """
    apk = report.get("apk") if isinstance(report.get("apk"), dict) else {}
    findings = _items(report.get("findings"))
    corpus_parts: list[str] = []
    domains: set[str] = set()
    evidence_sources: set[str] = set()

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        domains.add(_enum_value(finding.get("domain")))
        if finding.get("engine"):
            evidence_sources.add(str(finding["engine"]))
        corpus_parts.extend((
            _text(finding.get("title")),
            _text(finding.get("detail")),
            _text(finding.get("metadata")),
        ))
        for evidence in _items(finding.get("evidence")):
            if isinstance(evidence, dict) and evidence.get("engine"):
                evidence_sources.add(str(evidence["engine"]))

    corpus = " ".join(corpus_parts).lower()
    libraries = [str(x) for x in _items(apk.get("libraries"))]
    library_text = " ".join(libraries).lower()
    full_text = corpus + " " + library_text
    activities = _items(apk.get("activities"))
    services = _items(apk.get("services"))
    receivers = _items(apk.get("receivers"))
    providers = _items(apk.get("providers"))
    native_abis = _items(apk.get("native_abis"))

    webview_signal = bool(re.search(r"\b(webview|chromium|android\.webkit)\b", full_text))
    native_ui_signal = bool(re.search(
        r"\b(androidx\.appcompat|androidx\.compose|recyclerview|fragmentactivity|"
        r"constraintlayout|materialcomponents)\b", full_text
    ))
    if webview_signal and native_ui_signal:
        presentation = "HYBRID_OR_WEBVIEW_INDICATED"
    elif webview_signal:
        presentation = "WEBVIEW_INDICATED"
    elif native_ui_signal:
        presentation = "NATIVE_ANDROID_UI_INDICATED"
    else:
        presentation = "UNKNOWN"

    playback_summary = report.get("playback_summary") if isinstance(report.get("playback_summary"), dict) else {}
    detected_players = _items(playback_summary.get("players_detected"))
    if detected_players:
        playback = "PLAYER_COMPONENTS_REPORTED_STATICALLY"
    elif re.search(r"\b(exoplayer|media3|vlc|ijkplayer)\b", full_text):
        playback = "EMBEDDED_PLAYER_LIBRARY_INDICATED"
    elif re.search(r"\b(external player|explicit intent|intent extras|player package)\b", full_text):
        playback = "EXTERNAL_PLAYER_HANDOFF_INDICATED"
    elif "PLAYBACK" in domains:
        playback = "PLAYBACK_REFERENCES_FOUND_MODEL_UNKNOWN"
    else:
        playback = "UNKNOWN"

    network = (
        "NETWORK_LAYER_REFERENCES_FOUND"
        if domains.intersection({"API_CLIENT", "NETWORK_REPO", "NETWORK"})
        or re.search(r"\b(okhttp|retrofit|httpurlconnection|graphql)\b", full_text)
        else "UNKNOWN"
    )
    persistence = (
        "LOCAL_PERSISTENCE_REFERENCES_FOUND"
        if "LOCAL_DATABASE" in domains or re.search(r"\b(roomdatabase|sqlite|sharedpreferences)\b", full_text)
        else "UNKNOWN"
    )

    return {
        "schema": "hama.cs3.android-architecture/v1",
        "analysis_boundary": "STATIC_ONLY",
        "application_structure": {
            "activity_count": len(activities),
            "service_count": len(services),
            "receiver_count": len(receivers),
            "provider_count": len(providers),
            "native_abi_count": len(native_abis),
        },
        "presentation_model": {
            "status": presentation,
            "confidence": "INFERRED" if presentation != "UNKNOWN" else "UNKNOWN",
        },
        "network_layer": {
            "status": network,
            "confidence": "INFERRED" if network != "UNKNOWN" else "UNKNOWN",
        },
        "persistence_layer": {
            "status": persistence,
            "confidence": "INFERRED" if persistence != "UNKNOWN" else "UNKNOWN",
        },
        "playback_integration": {
            "status": playback,
            "confidence": "INFERRED" if playback != "UNKNOWN" else "UNKNOWN",
        },
        "evidence_sources": sorted(evidence_sources),
        "limitations": [
            "Static indicators do not prove runtime behavior or successful integration.",
            "Unknown dimensions remain unknown; no backend, authentication, or player is assumed.",
            "No APK execution, live network access, credential extraction, or DRM analysis was performed.",
        ],
    }
