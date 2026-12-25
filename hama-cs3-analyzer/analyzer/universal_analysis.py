"""Extensible, evidence-first analysis contracts independent of artifact/runtime type.

Adapters inspect supplied artifacts; this layer never executes the analyzed application.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable, Mapping, Protocol, Sequence


class ArtifactKind(str, Enum):
    ANDROID_APK = "ANDROID_APK"
    ANDROID_APKS = "ANDROID_APKS"
    ANDROID_AAB = "ANDROID_AAB"
    JVM_ARCHIVE = "JVM_ARCHIVE"
    WEB_BUNDLE = "WEB_BUNDLE"
    SOURCE_TREE = "SOURCE_TREE"
    IOS_ARCHIVE = "IOS_ARCHIVE"
    DESKTOP_PACKAGE = "DESKTOP_PACKAGE"
    NETWORK_CAPTURE = "NETWORK_CAPTURE"
    UNKNOWN = "UNKNOWN"


class EvidenceConfidence(str, Enum):
    CONFIRMED = "CONFIRMED"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class EvidenceKind(str, Enum):
    STATIC_SOURCE = "STATIC_SOURCE"
    STATIC_BINARY = "STATIC_BINARY"
    ARCHIVE_STRING = "ARCHIVE_STRING"
    NETWORK_REQUEST = "NETWORK_REQUEST"
    NETWORK_RESPONSE = "NETWORK_RESPONSE"
    AUTH_FLOW = "AUTH_FLOW"
    SESSION_FLOW = "SESSION_FLOW"
    PLAYBACK_FLOW = "PLAYBACK_FLOW"
    MANUAL_VERIFIED = "MANUAL_VERIFIED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ArtifactDescriptor:
    path: Path
    kind: ArtifactKind
    media_type: str = "application/octet-stream"
    platform: str | None = None
    technology_hints: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Evidence:
    source: str
    locator: str
    confidence: EvidenceConfidence
    excerpt: str | None = None
    kind: EvidenceKind = EvidenceKind.UNKNOWN


@dataclass(frozen=True)
class CanonicalFinding:
    """Technology-neutral observation consumed by downstream planning/generation."""
    capability: str
    operation: str
    protocol: str | None = None
    method: str | None = None
    path_template: str | None = None
    evidence: tuple[Evidence, ...] = ()
    attributes: Mapping[str, Any] = field(default_factory=dict)


class AnalysisAdapter(Protocol):
    name: str

    def supports(self, artifact: ArtifactDescriptor) -> bool:
        """Return true only when this adapter can inspect the supplied artifact."""

    def analyze(self, artifact: ArtifactDescriptor) -> Iterable[CanonicalFinding]:
        """Return normalized observations with traceable evidence."""


ADAPTER_API_VERSION = 1


class AdapterSelectionError(ValueError):
    pass


def validate_analysis_adapter(adapter: object) -> None:
    """Validate the stable adapter boundary before a plugin enters the registry."""
    name = getattr(adapter, "name", None)
    if not isinstance(name, str) or not name.strip():
        raise ValueError("adapter name must be a non-empty string")
    if len(name) > 128 or not all(
        char.isalnum() or char in "._-" for char in name
    ):
        raise ValueError("adapter name contains unsupported characters")
    version = getattr(adapter, "api_version", ADAPTER_API_VERSION)
    if type(version) is not int or version != ADAPTER_API_VERSION:
        raise ValueError(
            f"adapter {name} uses API version {version!r}; "
            f"supported version is {ADAPTER_API_VERSION}"
        )
    if not callable(getattr(adapter, "supports", None)) or not callable(
        getattr(adapter, "analyze", None)
    ):
        raise TypeError("adapter must implement supports() and analyze()")


class AnalyzerRegistry:
    """Plugin registry; adding an adapter does not require editing orchestration code."""

    def __init__(self, adapters: Sequence[AnalysisAdapter] = ()) -> None:
        self._adapters: dict[str, AnalysisAdapter] = {}
        for adapter in adapters:
            self.register(adapter)

    def register(self, adapter: AnalysisAdapter) -> None:
        validate_analysis_adapter(adapter)
        name = adapter.name
        if name in self._adapters:
            raise ValueError(f"adapter already registered: {name}")
        self._adapters[name] = adapter

    def select(self, artifact: ArtifactDescriptor) -> tuple[AnalysisAdapter, ...]:
        return tuple(
            adapter for adapter in self._adapters.values()
            if adapter.supports(artifact)
        )

    def analyze(self, artifact: ArtifactDescriptor) -> list[CanonicalFinding]:
        selected = self.select(artifact)
        if not selected:
            raise AdapterSelectionError(
                f"No analysis adapter supports artifact kind {artifact.kind.value}"
            )
        findings: list[CanonicalFinding] = []
        for adapter in selected:
            for finding in adapter.analyze(artifact):
                if not isinstance(finding, CanonicalFinding):
                    raise TypeError(
                        f"adapter {adapter.name} returned a non-canonical finding"
                    )
                findings.append(finding)
        return findings

    @property
    def adapter_names(self) -> tuple[str, ...]:
        return tuple(self._adapters)


def confirmed_evidence(finding: CanonicalFinding) -> tuple[Evidence, ...]:
    """Return only directly confirmed provenance; inferred observations never upgrade."""
    return tuple(
        item for item in finding.evidence
        if item.confidence is EvidenceConfidence.CONFIRMED
        and item.source.strip()
        and item.locator.strip()
    )


def is_runtime_authorizing_evidence(item: Evidence) -> bool:
    """Whether one evidence item is strong enough to authorize a runtime operation."""
    return (
        item.confidence is EvidenceConfidence.CONFIRMED
        and bool(item.source.strip())
        and bool(item.locator.strip())
        and item.kind in {
            EvidenceKind.NETWORK_REQUEST,
            EvidenceKind.MANUAL_VERIFIED,
        }
    )


def runtime_confirming_evidence(finding: CanonicalFinding) -> tuple[Evidence, ...]:
    """Only direct request captures or explicit manual verification can authorize runtime plans.

    A static code reference may be confirmed as a code fact, but it does not prove
    that a request is sent, reachable, accepted, or still valid at runtime.
    """
    return tuple(item for item in finding.evidence if is_runtime_authorizing_evidence(item))
