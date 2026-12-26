"""Technology-neutral analysis orchestration and generator handoff."""
from __future__ import annotations

from dataclasses import asdict
from typing import Any

from analyzer.artifact_detection import describe_artifact
from analyzer.android_architecture import build_android_architecture_profile
from analyzer.android_component_map import build_android_component_map
from analyzer.evidence_correlation import correlate_findings
from analyzer.protocol_adapters import ProtocolAdapterRegistry
from analyzer.operation_contracts import synthesize_operation_contracts
from analyzer.backend_plans import build_backend_plans
from analyzer.universal_analysis import (
    AdapterSelectionError,
    AnalyzerRegistry,
    ArtifactDescriptor,
    CanonicalFinding,
    EvidenceConfidence,
    EvidenceKind,
    runtime_confirming_evidence,
)
from analyzer.runtime_adapters import (
    RuntimeAdapterSelectionError,
    RuntimeOperationCandidate,
    default_runtime_registry,
)
from analyzer.universal_adapters import (
    ApkStaticAdapter,
    ArchiveStringAdapter,
    HarCaptureAdapter,
    WebSourceAdapter,
    load_installed_adapters,
)


_CAPABILITY_DOMAIN_MAP = {
    "live_tv": "LIVE_TV",
    "channels": "CHANNELS",
    "categories": "CATEGORIES",
    "movies": "MOVIES",
    "series": "SERIES",
    "episodes": "EPISODES",
    "search": "SEARCH",
    "details": "DETAILS",
    "playback": "PLAYBACK",
    "movie": "MOVIES",
    "live": "LIVE_TV",
}


class UniversalAnalysisOrchestrator:
    """Dispatches by artifact capability; analysis adapters remain independently extensible."""

    def __init__(self, adapters: list[object] | None = None) -> None:
        configured = [
            ApkStaticAdapter(), WebSourceAdapter(), ArchiveStringAdapter(), HarCaptureAdapter(),
            *load_installed_adapters(),
        ] if adapters is None else adapters
        self.registry = AnalyzerRegistry(configured)

    def analyze(self, artifact_path) -> dict[str, Any]:
        artifact = describe_artifact(artifact_path)
        selected = self.registry.select(artifact)
        if not selected:
            raise AdapterSelectionError(
                f"Artifact kind {artifact.kind.value} was identified, but no installed "
                "analysis adapter supports it."
            )
        findings = self.registry.analyze(artifact)
        protocol_registry = ProtocolAdapterRegistry()
        protocol_analysis = [protocol_registry.normalize(item) for item in findings]
        operation_contracts = synthesize_operation_contracts(findings, protocol_analysis)
        backend_registry, backend_plans = build_backend_plans(operation_contracts)
        runtime_registry = default_runtime_registry()
        runtime_candidates = []
        runtime_blockers = []
        for finding in findings:
            if not (finding.protocol and finding.method and finding.path_template):
                continue
            evidence = runtime_confirming_evidence(finding)
            if not evidence:
                runtime_blockers.append(
                    f"Runtime candidate lacks a confirmed network-request capture "
                    f"or manual verification: {finding.capability}"
                )
                continue
            runtime_candidates.append(RuntimeOperationCandidate(
                capability=finding.capability,
                protocol=finding.protocol,
                method=finding.method,
                path_template=finding.path_template,
                evidence=evidence,
            ))
        runtime_plans = []
        for candidate in runtime_candidates:
            try:
                runtime_plans.extend(runtime_registry.plan([candidate]))
            except RuntimeAdapterSelectionError as ex:
                runtime_blockers.append(str(ex))
        report: dict[str, Any] = {
            "schema": "hama.cs3.universal-analysis/v1",
            "artifact": {
                "path": str(artifact.path),
                "kind": artifact.kind.value,
                "media_type": artifact.media_type,
                "platform": artifact.platform,
                "technology_hints": list(artifact.technology_hints),
                "metadata": dict(artifact.metadata),
            },
            "adapters": [adapter.name for adapter in selected],
            "findings": [self._finding_dict(item) for item in findings],
            "exchanges": correlate_findings(findings),
            "protocol_analysis": protocol_analysis,
            "protocol_adapters": list(protocol_registry.adapter_names),
            "operation_contracts": operation_contracts,
            "backend_adapters": list(backend_registry.adapter_names),
            "backend_plans": backend_plans,
            "runtime_adapters": list(runtime_registry.adapter_names),
            "runtime_plans": runtime_plans,
            "runtime_blockers": runtime_blockers,
            "limitations": [],
        }
        for adapter in selected:
            source_report = getattr(adapter, "last_report", None)
            if isinstance(source_report, dict):
                report["source_report"] = source_report
                if artifact.kind.value == "ANDROID_APK":
                    report["android_architecture_profile"] = (
                        build_android_architecture_profile(source_report)
                    )
                    report["android_component_map"] = (
                        build_android_component_map(source_report)
                    )
                break
        if not report["findings"]:
            report["limitations"].append(
                "No capability findings were confirmed by the selected static analyzers."
            )
        report["limitations"].append(
            "Static evidence does not prove live endpoint, authentication, session, or playback behavior."
        )
        return report

    @staticmethod
    def _finding_dict(finding: CanonicalFinding) -> dict[str, Any]:
        item = asdict(finding)
        item["evidence"] = [
            {
                **evidence,
                "confidence": evidence["confidence"].value,
                "kind": evidence["kind"].value,
            }
            for evidence in item["evidence"]
        ]
        return item


def universal_report_to_generator_input(report: dict[str, Any]) -> dict[str, Any]:
    """Translate normalized findings into the validated, conservative CS3 handoff schema."""
    source = report.get("source_report")
    if isinstance(source, dict):
        return source

    summaries: dict[str, dict[str, Any]] = {
        domain: {
            "status": "UNKNOWN",
            "confirmed_count": 0,
            "inferred_count": 0,
            "sample_symbols": [],
        }
        for domain in (
            "LIVE_TV", "CHANNELS", "CATEGORIES", "MOVIES", "SERIES",
            "EPISODES", "SEARCH", "DETAILS",
        )
    }
    legacy_findings = []
    playback_count = 0
    for item in report.get("findings", []):
        capability = str(item.get("capability", "")).lower()
        operation = str(item.get("operation", "")).lower()
        capability_leaf = capability.rsplit(".", 1)[-1].replace("-", "_")
        domain = _CAPABILITY_DOMAIN_MAP.get(
            capability_leaf, _CAPABILITY_DOMAIN_MAP.get(operation)
        )
        confidence_values = {
            str(e.get("confidence", "UNKNOWN")).upper()
            for e in item.get("evidence", [])
        }
        confidence = (
            "CONFIRMED" if "CONFIRMED" in confidence_values
            else "INFERRED" if "INFERRED" in confidence_values
            else "UNKNOWN"
        )
        if domain in summaries:
            summary = summaries[domain]
            if confidence == "CONFIRMED":
                summary["confirmed_count"] += 1
                summary["status"] = "CONFIRMED"
            elif confidence == "INFERRED":
                summary["inferred_count"] += 1
                if summary["status"] == "UNKNOWN":
                    summary["status"] = "INFERRED"
            summary["sample_symbols"].append(str(item.get("operation", ""))[:120])
        if domain == "PLAYBACK" and confidence == "CONFIRMED":
            playback_count += 1
        attrs = item.get("attributes") or {}
        legacy_findings.append({
            "domain": domain or str(item.get("capability", "UNKNOWN")).upper(),
            "title": str(attrs.get("title", item.get("operation", ""))),
            "detail": str(attrs.get("detail", "")),
            "confidence": confidence,
            "engine": str(attrs.get("engine", "UNIVERSAL_ADAPTER")),
            "evidence": [
                {
                    "file_path": str(evidence.get("source", "")),
                    "symbol": str(evidence.get("locator", "")),
                    "snippet_redacted": evidence.get("excerpt"),
                }
                for evidence in item.get("evidence", [])
            ],
            "metadata": {
                "protocol": item.get("protocol"),
                "method": item.get("method"),
                "path_template": item.get("path_template"),
            },
        })

    artifact = report.get("artifact") or {}
    return {
        "analyzer_version": "universal-v1",
        "job_id": "universal-analysis",
        "created_at_utc": "",
        "mode": "UNIVERSAL_ADAPTERS",
        "apk": {
            "package_name": None,
            "app_label": str((artifact.get("metadata") or {}).get("name", "Analyzed artifact")),
            "version_name": None,
            "sha256": "",
        },
        "engine_runs": [],
        "findings": legacy_findings,
        "relationships": [],
        "coverage": {
            "completed_stages": [],
            "incomplete_stages": [],
            "available_engines": list(report.get("adapters", [])),
            "unavailable_engines": [],
            "failed_engines": [],
            "coverage_pct": 0.0,
            "formula": "No cross-platform coverage score is inferred.",
        },
        "content_summary": summaries,
        "playback_summary": {
            "players_detected": [],
            "formats_referenced": [],
            "evidence_count": playback_count,
        },
        "incomplete_items": list(report.get("limitations", [])),
        "warnings": ["Universal adapter output is evidence-only; app-specific runtime mappings remain unverified."],
        "deletion_note": "Adapter-specific temporary data handling applies.",
        "release_gate_context": {
            "runtime_plans": list(report.get("runtime_plans", [])),
            "backend_plans": list(report.get("backend_plans", [])),
            "operation_contracts": list(report.get("operation_contracts", [])),
            "exchanges": list(report.get("exchanges", [])),
        },
    }
