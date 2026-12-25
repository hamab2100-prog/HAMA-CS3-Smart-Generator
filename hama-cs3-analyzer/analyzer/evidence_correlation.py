"""Conservative normalization and correlation of heterogeneous evidence.
Correlations require explicit shared capture provenance; similarity alone is insufficient.
"""
from __future__ import annotations
from dataclasses import asdict, dataclass
from typing import Any, Iterable
from analyzer.universal_analysis import CanonicalFinding, Evidence, EvidenceConfidence, EvidenceKind

@dataclass(frozen=True)
class EvidenceReview:
    source: str
    locator: str
    decision: str
    reviewer: str
    rationale: str
    reference: str

def create_evidence_review(evidence: Evidence, *, decision: str, reviewer: str, rationale: str, reference: str) -> EvidenceReview:
    decision, reviewer, rationale, reference = decision.strip().upper(), reviewer.strip(), rationale.strip(), reference.strip()
    if decision not in {"ACCEPT", "REJECT"}:
        raise ValueError("decision must be ACCEPT or REJECT")
    if not reviewer or not rationale or not reference:
        raise ValueError("reviewer, rationale, and reference are required")
    if len(reviewer) > 120 or len(rationale) > 1000 or len(reference) > 500:
        raise ValueError("review fields exceed their size limits")
    return EvidenceReview(evidence.source, evidence.locator, decision, reviewer, rationale, reference)

def correlate_findings(findings: Iterable[CanonicalFinding]) -> list[dict[str, Any]]:
    """Pair request/response observations only on shared explicit capture provenance."""
    groups: dict[tuple[str, str, int], dict[str, Any]] = {}
    for finding in findings:
        for evidence in finding.evidence:
            attrs = finding.attributes
            index, fmt = attrs.get("entry_index"), attrs.get("capture_format")
            if (not isinstance(index, int) or isinstance(index, bool) or index < 0
                or not isinstance(fmt, str) or not fmt.strip() or not evidence.source.strip()):
                continue
            key = (evidence.source, fmt, index)
            bucket = groups.setdefault(key, {"capture_source": key[0], "capture_format": key[1],
                "entry_index": key[2], "requests": [], "responses": [], "related_flows": []})
            item = {"capability": finding.capability, "operation": finding.operation,
                "protocol": finding.protocol, "method": finding.method,
                "path_template": finding.path_template, "confidence": evidence.confidence.value,
                "evidence_kind": evidence.kind.value, "locator": evidence.locator,
                "attributes": dict(finding.attributes)}
            if evidence.kind is EvidenceKind.NETWORK_REQUEST:
                bucket["requests"].append(item)
            elif evidence.kind is EvidenceKind.NETWORK_RESPONSE:
                bucket["responses"].append(item)
            elif evidence.kind in {EvidenceKind.AUTH_FLOW, EvidenceKind.SESSION_FLOW, EvidenceKind.PLAYBACK_FLOW}:
                bucket["related_flows"].append(item)
    exchanges = []
    for key in sorted(groups):
        group = groups[key]
        if not group["requests"] and not group["responses"]:
            continue
        group["correlation_status"] = ("MATCHED" if group["requests"] and group["responses"]
            else "REQUEST_ONLY" if group["requests"] else "RESPONSE_ONLY")
        group["review_status"] = "NOT_REVIEWED"
        group["runtime_authorized"] = False
        exchanges.append(group)
    return exchanges

def review_to_dict(review: EvidenceReview) -> dict[str, str]:
    return asdict(review)

def review_evidence(evidence: Evidence, review: EvidenceReview) -> Evidence:
    """Create separate manual-verification evidence after explicit ACCEPT."""
    if review.source != evidence.source or review.locator != evidence.locator:
        raise ValueError("review must reference the exact evidence item")
    if review.decision != "ACCEPT":
        raise ValueError("rejected evidence cannot be converted to verified evidence")
    return Evidence(source="manual-review:" + review.reviewer, locator=review.reference,
        confidence=EvidenceConfidence.CONFIRMED,
        excerpt="Explicit human review accepted this evidence; see review record.",
        kind=EvidenceKind.MANUAL_VERIFIED)