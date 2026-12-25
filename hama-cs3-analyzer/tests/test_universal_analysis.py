from pathlib import Path
import unittest

from analyzer.universal_analysis import (
    AdapterSelectionError,
    AnalysisAdapter,
    AnalyzerRegistry,
    ArtifactDescriptor,
    ArtifactKind,
    CanonicalFinding,
    Evidence,
    EvidenceConfidence,
    confirmed_evidence,
    ADAPTER_API_VERSION,
    validate_analysis_adapter,
)


class FixtureAdapter:
    def __init__(self, name, kinds, finding):
        self.name = name
        self.kinds = set(kinds)
        self.finding = finding

    def supports(self, artifact):
        return artifact.kind in self.kinds

    def analyze(self, artifact):
        return [self.finding]


class UniversalAnalysisTests(unittest.TestCase):
    def descriptor(self, kind):
        return ArtifactDescriptor(path=Path("fixture.bin"), kind=kind)

    def test_new_web_adapter_registers_without_core_changes(self):
        finding = CanonicalFinding(
            capability="catalog.search",
            operation="search",
            protocol="graphql",
            method="POST",
            path_template="/graphql",
            evidence=(Evidence("web-bundle", "assets/app.js:query Search", EvidenceConfidence.CONFIRMED),),
        )
        registry = AnalyzerRegistry()
        registry.register(FixtureAdapter("web-graphql", {ArtifactKind.WEB_BUNDLE}, finding))

        results = registry.analyze(self.descriptor(ArtifactKind.WEB_BUNDLE))

        self.assertEqual(["catalog.search"], [item.capability for item in results])
        self.assertEqual("graphql", results[0].protocol)
        self.assertEqual(("web-graphql",), registry.adapter_names)

    def test_multiple_independent_adapters_can_inspect_same_artifact(self):
        apk = self.descriptor(ArtifactKind.ANDROID_APK)
        one = CanonicalFinding("catalog.search", "search")
        two = CanonicalFinding("media.playback", "resolve")
        registry = AnalyzerRegistry([
            FixtureAdapter("manifest-inspector", {ArtifactKind.ANDROID_APK}, one),
            FixtureAdapter("bytecode-inspector", {ArtifactKind.ANDROID_APK}, two),
            FixtureAdapter("web-inspector", {ArtifactKind.WEB_BUNDLE}, one),
        ])
        self.assertEqual([one, two], registry.analyze(apk))

    def test_unsupported_artifact_is_explicit_not_guessed(self):
        registry = AnalyzerRegistry([
            FixtureAdapter("apk-only", {ArtifactKind.ANDROID_APK}, CanonicalFinding("x", "y"))
        ])
        with self.assertRaises(AdapterSelectionError):
            registry.analyze(self.descriptor(ArtifactKind.IOS_ARCHIVE))

    def test_duplicate_adapter_names_are_rejected(self):
        item = FixtureAdapter("same", {ArtifactKind.WEB_BUNDLE}, CanonicalFinding("x", "y"))
        registry = AnalyzerRegistry([item])
        with self.assertRaisesRegex(ValueError, "already registered"):
            registry.register(item)

    def test_confirmed_evidence_is_not_inferred_or_unknown(self):
        finding = CanonicalFinding(
            "catalog.search",
            "search",
            evidence=(
                Evidence("traffic", "request-1", EvidenceConfidence.CONFIRMED),
                Evidence("decompiler", "symbol-2", EvidenceConfidence.INFERRED),
                Evidence("", "missing-source", EvidenceConfidence.CONFIRMED),
                Evidence("unknown", "unknown-3", EvidenceConfidence.UNKNOWN),
            ),
        )
        self.assertEqual(("request-1",), tuple(e.locator for e in confirmed_evidence(finding)))

    def test_adapter_api_version_is_checked(self):
        class FutureAdapter:
            name = "future.adapter"
            api_version = ADAPTER_API_VERSION + 1
            def supports(self, artifact):
                return True
            def analyze(self, artifact):
                return []

        with self.assertRaisesRegex(ValueError, "API version"):
            AnalyzerRegistry([FutureAdapter()])

    def test_adapter_name_is_validated(self):
        class InvalidNameAdapter:
            name = "invalid/name"
            def supports(self, artifact):
                return True
            def analyze(self, artifact):
                return []

        with self.assertRaisesRegex(ValueError, "unsupported characters"):
            AnalyzerRegistry([InvalidNameAdapter()])

    def test_legacy_adapter_without_version_uses_current_contract(self):
        adapter = FixtureAdapter(
            "legacy-compatible",
            {ArtifactKind.WEB_BUNDLE},
            CanonicalFinding("catalog.search", "search"),
        )
        validate_analysis_adapter(adapter)
        self.assertEqual(ADAPTER_API_VERSION, getattr(adapter, "api_version", 1))

    def test_adapter_must_return_canonical_findings(self):
        class BrokenAdapter:
            name = "broken"
            def supports(self, artifact):
                return True
            def analyze(self, artifact):
                return [{"endpoint": "/guess"}]

        with self.assertRaisesRegex(TypeError, "non-canonical"):
            AnalyzerRegistry([BrokenAdapter()]).analyze(self.descriptor(ArtifactKind.UNKNOWN))


if __name__ == "__main__":
    unittest.main()
