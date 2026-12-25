"""Built-in and installed extension adapters for universal artifact analysis."""
from __future__ import annotations

from importlib.metadata import entry_points
from pathlib import Path
import re
import zipfile
from urllib.parse import urlsplit
from typing import Iterable

from analyzer.models import Confidence
from analyzer.orchestrator import AdaptiveApkOrchestrator
from analyzer.network_capture import HarCaptureAdapter

from analyzer.universal_analysis import (
    ArtifactDescriptor,
    ArtifactKind,
    CanonicalFinding,
    Evidence,
    EvidenceConfidence,
    EvidenceKind,
    validate_analysis_adapter,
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
                    kind=EvidenceKind.STATIC_BINARY,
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




class WebSourceAdapter:
    """Bounded static scanner for web/source trees; observations remain inferred."""

    name = "web.source.static"
    MAX_FILES = 500
    MAX_FILE_BYTES = 1_000_000
    MAX_TOTAL_BYTES = 20_000_000
    MAX_FINDINGS = 2_000
    SOURCE_SUFFIXES = {
        ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
        ".html", ".json", ".py", ".java", ".kt", ".swift", ".cs", ".go", ".rs",
    }
    REQUEST_PATTERN = re.compile(
        r"(?P<client>fetch|axios(?:\.(?:get|post|put|patch|delete))?|request)"
        r"\s*\(\s*['\"](?P<url>[^'\"]{1,2048})['\"]",
        re.IGNORECASE,
    )
    METHOD_PATTERN = re.compile(
        r"""method\s*:\s*['"](GET|POST|PUT|PATCH|DELETE)['"]""",
        re.IGNORECASE,
    )
    AUTH_PATTERN = re.compile(
        r"\b(authorization|bearer|oauth2?|access[_-]?token|refresh[_-]?token|"
        r"login|signin|authenticate|set-cookie)\b",
        re.IGNORECASE,
    )
    SESSION_PATTERN = re.compile(
        r"\b(session(?:id|token)?|cookie|credentials|withcredentials|"
        r"samesite|csrf|xsrf)\b",
        re.IGNORECASE,
    )

    def supports(self, artifact: ArtifactDescriptor) -> bool:
        return artifact.kind in {ArtifactKind.WEB_BUNDLE, ArtifactKind.SOURCE_TREE}

    def _source_entries(self, artifact: ArtifactDescriptor):
        if artifact.path.is_dir():
            count = total = 0
            for path in artifact.path.rglob("*"):
                if not path.is_file() or path.suffix.lower() not in self.SOURCE_SUFFIXES:
                    continue
                if count >= self.MAX_FILES:
                    break
                try:
                    size = path.stat().st_size
                    if size > self.MAX_FILE_BYTES or total + size > self.MAX_TOTAL_BYTES:
                        continue
                    data = path.read_bytes()
                except OSError:
                    continue
                count += 1
                total += len(data)
                yield path.relative_to(artifact.path).as_posix(), data
            return
        if zipfile.is_zipfile(artifact.path):
            count = total = 0
            try:
                with zipfile.ZipFile(artifact.path) as archive:
                    for info in archive.infolist():
                        if info.is_dir() or Path(info.filename).suffix.lower() not in self.SOURCE_SUFFIXES:
                            continue
                        if count >= self.MAX_FILES:
                            break
                        if info.file_size > self.MAX_FILE_BYTES or total + info.file_size > self.MAX_TOTAL_BYTES:
                            continue
                        try:
                            data = archive.read(info)
                        except (OSError, RuntimeError, zipfile.BadZipFile):
                            continue
                        count += 1
                        total += len(data)
                        yield info.filename, data
            except (OSError, zipfile.BadZipFile, RuntimeError):
                return

    def analyze(self, artifact: ArtifactDescriptor) -> Iterable[CanonicalFinding]:
        findings = []
        for relative_path, raw in self._source_entries(artifact):
            source = raw.decode("utf-8", errors="replace")
            lines = source.splitlines()
            for match in self.REQUEST_PATTERN.finditer(source):
                if len(findings) >= self.MAX_FINDINGS:
                    return findings
                raw_url = match.group("url").strip()
                if not raw_url or raw_url.startswith(("data:", "javascript:")):
                    continue
                try:
                    parsed = urlsplit(raw_url)
                except ValueError:
                    continue
                if parsed.scheme and parsed.scheme not in {"http", "https"}:
                    continue
                if parsed.username or parsed.password:
                    continue
                path = parsed.path or "/"
                if not path.startswith("/") or path.startswith("//") or ".." in path.split("/"):
                    continue
                line_number = source.count("\n", 0, match.start()) + 1
                client = match.group("client").lower()
                method_match = re.search(r"\.(get|post|put|patch|delete)$", client)
                method = method_match.group(1).upper() if method_match else "GET"
                if not method_match:
                    nearby = "\n".join(lines[max(0, line_number - 1):line_number + 4])
                    config_method = self.METHOD_PATTERN.search(nearby)
                    if config_method:
                        method = config_method.group(1).upper()
                protocol = "graphql" if "graphql" in path.lower() else (
                    parsed.scheme if parsed.scheme else "http"
                )
                findings.append(CanonicalFinding(
                    capability="network.request",
                    operation="request",
                    protocol=protocol,
                    method=method,
                    path_template=path,
                    evidence=(Evidence(
                        source="web-source-static",
                        locator=f"{relative_path}:{line_number}",
                        confidence=EvidenceConfidence.INFERRED,
                        excerpt="Static request call detected; source text omitted.",
                        kind=EvidenceKind.STATIC_SOURCE,
                    ),),
                    attributes={
                        "client": client,
                        "host": parsed.hostname,
                        "query_present": bool(parsed.query),
                        "static_only": True,
                    },
                ))
            for line_number, line in enumerate(lines, start=1):
                for pattern, capability, operation in (
                    (self.AUTH_PATTERN, "auth.flow", "auth_reference"),
                    (self.SESSION_PATTERN, "session.flow", "session_reference"),
                ):
                    marker = pattern.search(line)
                    if not marker:
                        continue
                    if len(findings) >= self.MAX_FINDINGS:
                        return findings
                    findings.append(CanonicalFinding(
                        capability=capability,
                        operation=operation,
                        evidence=(Evidence(
                            source="web-source-static",
                            locator=f"{relative_path}:{line_number}",
                            confidence=EvidenceConfidence.INFERRED,
                            excerpt="Authentication/session identifier reference detected; source value omitted.",
                            kind=EvidenceKind.STATIC_SOURCE,
                        ),),
                        attributes={
                            "indicator": marker.group(1).lower(),
                            "static_only": True,
                            "secret_value_extracted": False,
                        },
                    ))
        return findings




class ArchiveStringAdapter:
    """Bounded URL-string discovery for non-APK archives; never upgrades strings to confirmed APIs."""

    name = "archive.endpoint.strings"
    MAX_ENTRIES = 5_000
    MAX_ENTRY_BYTES = 2_000_000
    MAX_TOTAL_BYTES = 50_000_000
    URL_PATTERN = re.compile(rb"https?://[^\x00-\x20\"'<>]{1,2048}", re.IGNORECASE)

    SUPPORTED_KINDS = {
        ArtifactKind.ANDROID_AAB,
        ArtifactKind.ANDROID_APKS,
        ArtifactKind.IOS_ARCHIVE,
        ArtifactKind.JVM_ARCHIVE,
        ArtifactKind.DESKTOP_PACKAGE,
    }

    def supports(self, artifact: ArtifactDescriptor) -> bool:
        return artifact.kind in self.SUPPORTED_KINDS and zipfile.is_zipfile(artifact.path)

    def analyze(self, artifact: ArtifactDescriptor) -> Iterable[CanonicalFinding]:
        findings = []
        total = 0
        try:
            with zipfile.ZipFile(artifact.path) as archive:
                for index, info in enumerate(archive.infolist()):
                    if index >= self.MAX_ENTRIES:
                        break
                    if info.is_dir() or info.file_size > self.MAX_ENTRY_BYTES:
                        continue
                    if total + info.file_size > self.MAX_TOTAL_BYTES:
                        break
                    try:
                        raw = archive.read(info)
                    except (OSError, RuntimeError, zipfile.BadZipFile):
                        continue
                    total += len(raw)
                    for match in self.URL_PATTERN.finditer(raw):
                        value = match.group(0).decode("ascii", errors="ignore").rstrip(".,);]")
                        try:
                            parsed = urlsplit(value)
                        except ValueError:
                            continue
                        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                            continue
                        if parsed.username or parsed.password:
                            continue
                        path = parsed.path or "/"
                        if ".." in path.split("/"):
                            continue
                        findings.append(CanonicalFinding(
                            capability="network.endpoint",
                            operation="endpoint_string",
                            protocol="graphql" if "graphql" in path.lower() else parsed.scheme,
                            method=None,
                            path_template=path,
                            evidence=(Evidence(
                                source="archive-string-scan",
                                locator=f"{info.filename}:byte-{match.start()}",
                                confidence=EvidenceConfidence.INFERRED,
                                excerpt="Endpoint-like string found in archive; raw value omitted.",
                                kind=EvidenceKind.ARCHIVE_STRING,
                            ),),
                            attributes={
                                "host": parsed.hostname,
                                "artifact_kind": artifact.kind.value,
                                "static_only": True,
                            },
                        ))
                        if len(findings) >= 2_000:
                            return findings
        except (OSError, zipfile.BadZipFile, RuntimeError):
            return findings
        return findings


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
        validate_analysis_adapter(adapter)
        adapters.append(adapter)
    return adapters
