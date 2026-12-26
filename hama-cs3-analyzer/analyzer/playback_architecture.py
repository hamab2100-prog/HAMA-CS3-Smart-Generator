"""Conservative playback architecture classification from static analyzer output.

This module does not execute APKs, resolve streams, or infer that an external
player handoff is the only playback path. All static candidates remain inferred.
"""
from __future__ import annotations

from typing import Any


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def build_playback_architecture(report: dict[str, Any]) -> dict[str, Any]:
    """Return architecture candidates and an evidence-gated Cloudstream capability."""
    summary = report.get("playback_summary")
    if not isinstance(summary, dict):
        summary = {}

    candidates = [
        item for item in _list(summary.get("external_handoff_candidates"))
        if isinstance(item, dict) and str(item.get("status", "")).upper() == "INFERRED"
    ]
    players = sorted({
        str(item).strip() for item in _list(summary.get("players_detected"))
        if isinstance(item, str) and item.strip()
    })
    findings = _list(report.get("findings"))
    webview_media_refs = []
    for candidate in _list(summary.get("webview_media_candidates")):
        if not isinstance(candidate, dict) or str(candidate.get("status", "")).upper() != "INFERRED":
            continue
        for ref in _list(candidate.get("evidence_refs")):
            if isinstance(ref, dict):
                webview_media_refs.append({
                    "file": str(ref.get("file", "")),
                    "symbol": str(ref.get("symbol") or ""),
                    "line": ref.get("line"),
                })
    custom_player_refs = []
    for candidate in _list(summary.get("custom_player_candidates")):
        if not isinstance(candidate, dict) or str(candidate.get("status", "")).upper() != "INFERRED":
            continue
        for ref in _list(candidate.get("evidence_refs")):
            if isinstance(ref, dict):
                custom_player_refs.append({
                    "file": str(ref.get("file", "")),
                    "symbol": str(ref.get("symbol") or ""),
                    "line": ref.get("line"),
                })
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        metadata = finding.get("metadata") if isinstance(finding.get("metadata"), dict) else {}
        kind = str(metadata.get("signal_kind", ""))
        evidence = _list(finding.get("evidence"))
        refs = [
            {
                "file": str(ref.get("file_path", "")),
                "symbol": str(ref.get("symbol") or ""),
                "line": ref.get("line"),
            }
            for ref in evidence if isinstance(ref, dict)
        ]
        if kind == "webview_media_handoff_candidate":
            webview_media_refs.extend(refs)
        elif kind == "custom_player_handoff_candidate":
            custom_player_refs.extend(refs)

    # The summary and raw findings may describe the same signal; keep one reference.
    webview_media_refs = list({
        (ref["file"], ref["symbol"], ref["line"]): ref
        for ref in webview_media_refs
    }.values())
    custom_player_refs = list({
        (ref["file"], ref["symbol"], ref["line"]): ref
        for ref in custom_player_refs
    }.values())

    observed = []
    if players:
        observed.append("EMBEDDED_LIBRARY_INDICATED")
    if candidates:
        observed.append("EXTERNAL_INTENT_CANDIDATE")
    if webview_media_refs:
        observed.append("WEBVIEW_MEDIA_CANDIDATE")
    if custom_player_refs:
        observed.append("CUSTOM_PLAYER_CANDIDATE")

    if len(observed) > 1:
        architecture = "MULTIPLE_CANDIDATES"
    elif observed:
        architecture = observed[0]
    else:
        architecture = "UNKNOWN"

    refs = []
    for candidate in candidates:
        refs.extend(_list(candidate.get("evidence_refs")))
    refs.extend(webview_media_refs)
    refs.extend(custom_player_refs)

    # Library presence or a handoff candidate does not establish the URL's
    # source, required request context, or Cloudstream compatibility.
    return {
        "schema": "hama.cs3.playback-architecture/v1",
        "analysis_boundary": "STATIC_ONLY",
        "architecture": architecture,
        "confidence": "INFERRED" if observed else "UNKNOWN",
        "observed_candidates": observed,
        "embedded_player_libraries": players,
        "external_handoff_candidate_count": len(candidates),
        "evidence_refs": refs[:50],
        "cloudstream_capability": "UNKNOWN",
        "strategy_status": "BLOCKED_UNTIL_PLAYBACK_DATA_FLOW_IS_CONFIRMED",
        "limitations": [
            "A player library reference does not prove that the app uses it for the observed content.",
            "An external VIEW/URI/MIME candidate does not prove the handoff is the only playback path.",
            "A handoff candidate does not prove that its URI or required request context can be reconstructed.",
            "No URL, headers, cookies, package identifiers, or credentials are copied into this profile.",
        ],
    }
