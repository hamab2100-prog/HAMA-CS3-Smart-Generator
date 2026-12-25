"""Bounded, privacy-preserving import of HAR request/response metadata.

HAR files are treated as untrusted evidence. Imported records are INFERRED,
never CONFIRMED, because a JSON file alone cannot prove capture provenance.
Headers, cookies, query strings, request/response bodies and credentials are
never copied into findings.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from analyzer.universal_analysis import (
    ArtifactDescriptor,
    ArtifactKind,
    CanonicalFinding,
    Evidence,
    EvidenceConfidence,
    EvidenceKind,
)

MAX_HAR_BYTES = 10 * 1024 * 1024
MAX_HAR_ENTRIES = 2000
MAX_URL_LENGTH = 8192
_SEGMENT_SECRET = re.compile(
    r"(?i)(?:^[0-9a-f]{24,}$|^[A-Za-z0-9_-]{32,}$|"
    r"^[0-9a-f]{8}-[0-9a-f-]{27,}$|^[^/@]+@[^/@]+$)"
)
_NUMERIC_SEGMENT = re.compile(r"^\d{3,}$")
_SAFE_STATIC_SEGMENT = re.compile(r"^[a-z][a-z_-]{0,39}$")


def _safe_path(raw_url: str) -> tuple[str, str] | None:
    if not isinstance(raw_url, str) or not raw_url or len(raw_url) > MAX_URL_LENGTH:
        return None
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            return None
    except ValueError:
        return None
    segments = []
    for segment in parsed.path.split("/"):
        if not segment:
            continue
        if (
            _SEGMENT_SECRET.fullmatch(segment)
            or _NUMERIC_SEGMENT.fullmatch(segment)
            or not (
                _SAFE_STATIC_SEGMENT.fullmatch(segment)
                or re.fullmatch(r"v[0-9]{1,2}", segment)
            )
            or "%" in segment
        ):
            segments.append("{redacted}")
        else:
            segments.append(segment)
    path = "/" + "/".join(segments)
    return parsed.scheme.lower(), path


class HarCaptureAdapter:
    """Imports only normalized metadata from a HAR 1.2 capture file."""

    name = "network.har.import"
    api_version = 1

    def supports(self, artifact: ArtifactDescriptor) -> bool:
        return artifact.kind is ArtifactKind.NETWORK_CAPTURE

    def analyze(self, artifact: ArtifactDescriptor):
        path = Path(artifact.path)
        if path.stat().st_size > MAX_HAR_BYTES:
            raise ValueError("HAR file exceeds the 10 MiB import limit.")
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as ex:
            raise ValueError(f"Could not parse HAR file: {ex}") from ex
        log = payload.get("log") if isinstance(payload, dict) else None
        entries = log.get("entries") if isinstance(log, dict) else None
        if not isinstance(entries, list):
            raise ValueError("HAR file must contain log.entries.")
        if len(entries) > MAX_HAR_ENTRIES:
            raise ValueError("HAR entry count exceeds the 2000-entry limit.")

        findings = []
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            request = entry.get("request")
            if not isinstance(request, dict):
                continue
            safe = _safe_path(request.get("url"))
            method = request.get("method")
            if safe is None or not isinstance(method, str):
                continue
            method = method.strip().upper()
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                continue
            scheme, path_template = safe
            findings.append(CanonicalFinding(
                capability="network.request",
                operation="captured_request",
                protocol=scheme,
                method=method,
                path_template=path_template,
                evidence=(Evidence(
                    source="har-import",
                    locator=f"entry:{index}:request",
                    confidence=EvidenceConfidence.INFERRED,
                    excerpt="Imported HAR request metadata; payload and headers omitted.",
                    kind=EvidenceKind.NETWORK_REQUEST,
                ),),
                attributes={"capture_format": "HAR-1.2", "entry_index": index},
            ))
            response = entry.get("response")
            if isinstance(response, dict):
                status = response.get("status")
                findings.append(CanonicalFinding(
                    capability="network.response",
                    operation="captured_response",
                    protocol=scheme,
                    evidence=(Evidence(
                        source="har-import",
                        locator=f"entry:{index}:response",
                        confidence=EvidenceConfidence.INFERRED,
                        excerpt="Imported HAR response metadata; payload and headers omitted.",
                        kind=EvidenceKind.NETWORK_RESPONSE,
                    ),),
                    attributes={
                        "capture_format": "HAR-1.2",
                        "entry_index": index,
                        "status_code": status if type(status) is int and 100 <= status <= 599 else None,
                    },
                ))
        return findings
