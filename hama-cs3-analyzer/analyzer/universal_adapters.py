"""Built-in and installed extension adapters for universal artifact analysis."""
from __future__ import annotations

from importlib.metadata import entry_points
from typing import Iterable

from analyzer.models import Confidence
from analyzer.orchestrator import AdaptiveApkOrchestrator
from analyzer.universal_analysis import (
    ArtifactDescriptor,
    ArtifactKind,
    CanonicalFinding,
    Evidence,
    EvidenceConfidence,
)


class ApkStaticAdapter:
    name = "android.apk.static"

    def __init__(self) -> None:
        self.last_report = None

    def supports(self, artifact: ArtifactDescriptor) -> bool:
        return artifact.kind is ArtifactKind.ANDROID_APK

    def analyze(self, artifact: ArtifactDescriptor) -> Iterable[CanonicalFinding]:
        report = AdaptiveApkOrchestrator().analyze(artifact.path)
        self.last_report = report.to_dict()
        results = []
        for finding in report.findings:
            confidence = {
                Confidence.CONFIRMED: EvidenceConfidence.CONFIRMED,
                Confidence.INFERRED: EvidenceConfidence.INFERRED,
                Confidence.UNKNOWN: EvidenceConfidence.UNKNOWN,
            }.get(finding.confidence, EvidenceConfidence.UNKNOWN)
            evidence = tuple(
                Evidence(
                    source=finding.engine,
                    locator=":".join(
                        part for part in (
                            ref.file_path,
                            ref.symbol or "",
                            str(ref.line) if ref.line is not None else "",
                        ) if part
                    ),
                    confidence=confidence,
                    excerpt=ref.snippet_redacted,
                )
                for ref in finding.evidence
            )
            domain = getattr(finding.domain, "value", str(finding.domain)).lower()
            results.append(CanonicalFinding(
                capability=domain,
                operation=domain,
                evidence=evidence,
                attributes={
                    "title": finding.title,
                    "detail": finding.detail,
                    "confidence": confidence.value,
                    "engine": finding.engine,
                    "metadata": finding.metadata,
                },
            ))
        return results


def load_installed_adapters() -> list[object]:
    """Load third-party adapters registered under the hama_cs3.analyzers entry-point group.

    Each entry point may expose an adapter instance or a zero-argument factory.
    Invalid plugins fail loudly rather than silently reducing analysis coverage.
    """
    discovered = entry_points(group="hama_cs3.analyzers")
    adapters = []
    for item in discovered:
        loaded = item.load()
        adapter = loaded() if isinstance(loaded, type) else loaded
        adapters.append(adapter)
    return adapters
