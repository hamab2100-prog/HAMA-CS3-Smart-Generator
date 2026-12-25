"""Minimal, side-effect-free third-party adapter example.

Replace the supports/analyze logic with bounded static inspection for your
artifact type. Never execute the analyzed application or infer confirmed facts.
"""
from analyzer.universal_analysis import (
    ArtifactKind,
    CanonicalFinding,
    Evidence,
    EvidenceConfidence,
    EvidenceKind,
)


class FixtureSourceAdapter:
    name = "example.fixture-source"
    api_version = 1

    def supports(self, artifact):
        return (
            artifact.kind is ArtifactKind.SOURCE_TREE
            and artifact.metadata.get("fixture_plugin_demo") is True
        )

    def analyze(self, artifact):
        return [
            CanonicalFinding(
                capability="example.discovery",
                operation="fixture_marker",
                evidence=(
                    Evidence(
                        source=self.name,
                        locator="synthetic-fixture",
                        confidence=EvidenceConfidence.INFERRED,
                        excerpt="Synthetic plugin fixture; no source contents copied.",
                        kind=EvidenceKind.STATIC_SOURCE,
                    ),
                ),
                attributes={"static_only": True},
            )
        ]
