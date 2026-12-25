"""Stage E: Relationship mapping (DataSource -> API/Repo -> Model -> Content -> Player)."""

from __future__ import annotations

from typing import List

from analyzer.models import Confidence, ContentDomain, Finding, RelationshipEdge

_LAYER_MAP = {
    ContentDomain.NETWORK_REPO: "DATA_SOURCE",
    ContentDomain.LOCAL_DATABASE: "DATA_SOURCE",
    ContentDomain.API_CLIENT: "API_REPOSITORY",
    ContentDomain.DATA_MODEL: "MODEL",
    ContentDomain.CATEGORIES: "CATEGORY_CONTENT",
    ContentDomain.LIVE_TV: "CATEGORY_CONTENT",
    ContentDomain.CHANNELS: "CATEGORY_CONTENT",
    ContentDomain.MOVIES: "CATEGORY_CONTENT",
    ContentDomain.SERIES: "CATEGORY_CONTENT",
    ContentDomain.EPISODES: "CATEGORY_CONTENT",
    ContentDomain.SEARCH: "CATEGORY_CONTENT",
    ContentDomain.DETAILS: "CATEGORY_CONTENT",
    ContentDomain.PLAYBACK: "PLAYER",
}

_FLOW = [
    ("DATA_SOURCE", "API_REPOSITORY", "provides_transport_for"),
    ("API_REPOSITORY", "MODEL", "deserializes_into"),
    ("MODEL", "CATEGORY_CONTENT", "populates"),
    ("CATEGORY_CONTENT", "PLAYER", "supplies_media_to"),
]


def build_relationships(findings: List[Finding]) -> List[RelationshipEdge]:
    """Build conservative layer relationships backed strictly by discovered findings."""
    by_layer: dict[str, List[Finding]] = {}
    for f in findings:
        layer = _LAYER_MAP.get(f.domain)
        if layer:
            by_layer.setdefault(layer, []).append(f)

    edges: List[RelationshipEdge] = []
    for src_layer, dst_layer, rel in _FLOW:
        src_items = by_layer.get(src_layer, [])
        dst_items = by_layer.get(dst_layer, [])
        if not src_items or not dst_items:
            continue
        # Conservative: only link representative nodes and mark as INFERRED unless backed by direct call graph.
        src = src_items[0]
        dst = dst_items[0]
        confidence = (
            Confidence.INFERRED
            if src.confidence == Confidence.CONFIRMED and dst.confidence == Confidence.CONFIRMED
            else Confidence.UNKNOWN
        )
        edges.append(
            RelationshipEdge(
                source_node=src.evidence[0].symbol or src.evidence[0].file_path if src.evidence else src.title,
                source_layer=src_layer,
                target_node=dst.evidence[0].symbol or dst.evidence[0].file_path if dst.evidence else dst.title,
                target_layer=dst_layer,
                relation=rel,
                confidence=confidence,
                evidence=(src.evidence[:1] + dst.evidence[:1]),
            )
        )
    return edges
