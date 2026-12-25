"""Evidence-preserving CS3 blueprint derived from a static analyzer report.

This module never treats static references as proof of working APIs or streams.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any
from analyzer.cs3_report import validate_analysis_report


@dataclass(frozen=True)
class DomainEvidence:
    domain: str
    status: str
    confirmed_count: int
    inferred_count: int
    sample_symbols: tuple[str, ...]


@dataclass(frozen=True)
class Cs3Blueprint:
    schema_version: int
    package_name: str | None
    app_label: str | None
    source_sha256: str
    domains: tuple[DomainEvidence, ...]
    playback_players: tuple[str, ...]
    playback_formats: tuple[str, ...]
    evidence_count: int
    generation_status: str
    blockers: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_TRACKED = ("LIVE_TV", "CHANNELS", "CATEGORIES", "MOVIES", "SERIES", "EPISODES", "SEARCH", "DETAILS")


def build_blueprint(report: dict[str, Any]) -> Cs3Blueprint:
    errors = validate_analysis_report(report)
    if errors:
        raise ValueError("Invalid analysis report: " + ", ".join(errors))
    apk = report.get("apk") or {}
    summary = report.get("content_summary") or {}
    playback = report.get("playback_summary") or {}
    domains = []
    for name in _TRACKED:
        item = summary.get(name) or {}
        domains.append(DomainEvidence(
            domain=name,
            status=str(item.get("status", "UNKNOWN")).upper(),
            confirmed_count=int(item.get("confirmed_count", 0) or 0),
            inferred_count=int(item.get("inferred_count", 0) or 0),
            sample_symbols=tuple(str(x) for x in (item.get("sample_symbols") or [])[:5]),
        ))

    blockers = []
    if not apk.get("package_name"):
        blockers.append("APP_IDENTITY_MISSING")
    # The current report schema does not expose verified endpoint/request mappings.
    blockers.append("API_RUNTIME_MAPPING_REQUIRED")
    if not playback.get("evidence_count"):
        blockers.append("PLAYBACK_EVIDENCE_MISSING")
    if not any(d.status == "CONFIRMED" for d in domains):
        blockers.append("CONTENT_DOMAIN_NOT_CONFIRMED")
    # Static inspection cannot establish endpoint parameters, auth/session behavior, or live stream validity.
    blockers.append("RUNTIME_VALIDATION_REQUIRED")

    return Cs3Blueprint(
        schema_version=1,
        package_name=apk.get("package_name"),
        app_label=apk.get("app_label"),
        source_sha256=str(apk.get("sha256", "")),
        domains=tuple(domains),
        playback_players=tuple(str(x) for x in playback.get("players_detected", [])),
        playback_formats=tuple(str(x) for x in playback.get("formats_referenced", [])),
        evidence_count=int(playback.get("evidence_count", 0) or 0),
        generation_status="BLOCKED" if blockers else "READY_FOR_REVIEW",
        blockers=tuple(dict.fromkeys(blockers)),
    )
