"""App-agnostic integration contract for generated CS3 providers.

Only explicit confirmed evidence is copied into confirmed sections. Static findings
are retained as leads and never converted into executable endpoints.
"""
from __future__ import annotations

from typing import Any
from analyzer.cs3_report import validate_analysis_report
from analyzer.playback_architecture import build_playback_architecture

SCHEMA_VERSION = 1
DOMAINS = ("LIVE_TV", "CHANNELS", "CATEGORIES", "MOVIES", "SERIES", "EPISODES", "SEARCH", "DETAILS")


def build_integration_contract(report: dict[str, Any]) -> dict[str, Any]:
    errors = validate_analysis_report(report)
    if errors:
        raise ValueError("Invalid analysis report: " + ", ".join(errors))
    apk = report.get("apk") or {}
    summaries = report.get("content_summary") or {}
    findings = report.get("findings") or []
    relationships = report.get("relationships") or []
    playback_architecture = build_playback_architecture(report)
    domains = {}
    for name in DOMAINS:
        item = summaries.get(name) or {}
        status = str(item.get("status", "UNKNOWN")).upper()
        if status not in {"CONFIRMED", "INFERRED", "UNKNOWN"}:
            status = "UNKNOWN"
        domains[name] = {
            "evidence_status": status,
            "confirmed_count": int(item.get("confirmed_count", 0) or 0),
            "inferred_count": int(item.get("inferred_count", 0) or 0),
            "symbols": [str(x) for x in (item.get("sample_symbols") or [])[:10]],
            "runtime_mapping": None,
        }
    evidence_leads = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        evidence_leads.append({
            "domain": str(finding.get("domain", "UNKNOWN")),
            "title": str(finding.get("title", "")),
            "confidence": str(finding.get("confidence", "UNKNOWN")),
            "engine": str(finding.get("engine", "UNKNOWN")),
            "detail": str(finding.get("detail", ""))[:1000],
        })
    edges = []
    for edge in relationships:
        if isinstance(edge, dict):
            edges.append({
                "source": str(edge.get("source_node", "")),
                "source_layer": str(edge.get("source_layer", "")),
                "target": str(edge.get("target_node", "")),
                "target_layer": str(edge.get("target_layer", "")),
                "relation": str(edge.get("relation", "")),
                "confidence": str(edge.get("confidence", "UNKNOWN")),
            })
    return {
        "schema_version": SCHEMA_VERSION,
        "application": {
            "package_name": apk.get("package_name"),
            "label": apk.get("app_label"),
            "version_name": apk.get("version_name"),
            "sha256": apk.get("sha256", ""),
        },
        "domains": domains,
        "evidence_leads": evidence_leads,
        "architecture_edges": edges,
        "api_operations": {
            "search": None, "home": None, "categories": None, "details": None,
            "episodes": None, "playback": None,
        },
        "authentication": None,
        "session_strategy": None,
        "pagination_strategy": None,
        "playback_strategy": None,
        "playback_architecture": playback_architecture,
        "integration_status": "REQUIRES_REAL_APP_EVIDENCE",
        "required_real_app_validation": [
            "Confirm request URLs, methods, headers, parameters, and response schemas.",
            "Confirm authentication, token refresh, cookies, and session lifecycle.",
            "Confirm content identifiers and mapping for each supported domain.",
            "Confirm playback URL resolution, headers, subtitles, and supported formats.",
            "Run end-to-end checks in the target app and Cloudstream on a real authorized app build.",
        ],
    }
