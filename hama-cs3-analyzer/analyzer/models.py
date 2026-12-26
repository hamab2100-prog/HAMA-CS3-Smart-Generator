from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Confidence(str, Enum):
    """Evidence provenance level — never merges inferred data with confirmed facts."""
    CONFIRMED = "CONFIRMED"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class EngineStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    SKIPPED = "SKIPPED"
    UNAVAILABLE = "UNAVAILABLE"


class ContentDomain(str, Enum):
    LIVE_TV = "LIVE_TV"
    CHANNELS = "CHANNELS"
    CATEGORIES = "CATEGORIES"
    MOVIES = "MOVIES"
    SERIES = "SERIES"
    EPISODES = "EPISODES"
    SEARCH = "SEARCH"
    DETAILS = "DETAILS"
    API_CLIENT = "API_CLIENT"
    NETWORK_REPO = "NETWORK_REPO"
    DATA_MODEL = "DATA_MODEL"
    LOCAL_DATABASE = "LOCAL_DATABASE"
    PLAYBACK = "PLAYBACK"
    LIBRARIES = "LIBRARIES"
    MANIFEST = "MANIFEST"
    NATIVE = "NATIVE"


@dataclass
class EvidenceRef:
    file_path: str
    symbol: Optional[str] = None
    line: Optional[int] = None
    snippet_redacted: Optional[str] = None


@dataclass
class Finding:
    domain: ContentDomain
    title: str
    detail: str
    confidence: Confidence
    engine: str
    evidence: List[EvidenceRef] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RelationshipEdge:
    """Directed edge in: DataSource -> API/Repository -> Model -> Category/Content -> Player."""
    source_node: str
    source_layer: str
    target_node: str
    target_layer: str
    relation: str
    confidence: Confidence
    evidence: List[EvidenceRef] = field(default_factory=list)


@dataclass
class EngineRun:
    engine: str
    version: Optional[str]
    status: EngineStatus
    stage: str
    elapsed_ms: int = 0
    reason: Optional[str] = None
    fallback_used: Optional[str] = None
    cache_hit: bool = False
    stats: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ApkMetadata:
    sha256: str
    size_bytes: int
    package_name: Optional[str] = None
    version_name: Optional[str] = None
    version_code: Optional[str] = None
    app_label: Optional[str] = None
    min_sdk: Optional[str] = None
    target_sdk: Optional[str] = None
    dex_count: int = 0
    native_abis: List[str] = field(default_factory=list)
    has_manifest: bool = False
    has_resources_arsc: bool = False
    is_signed: bool = False
    entry_count: int = 0
    uncompressed_bytes: int = 0
    permissions: List[str] = field(default_factory=list)
    activities: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    receivers: List[str] = field(default_factory=list)
    providers: List[str] = field(default_factory=list)
    libraries: List[str] = field(default_factory=list)


@dataclass
class CoverageMetrics:
    completed_stages: List[str]
    incomplete_stages: List[str]
    available_engines: List[str]
    unavailable_engines: List[str]
    failed_engines: List[str]
    coverage_pct: float
    formula: str
    evidence_completeness: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AnalysisReport:
    analyzer_version: str
    job_id: str
    created_at_utc: str
    mode: str
    apk: ApkMetadata
    engine_runs: List[EngineRun]
    findings: List[Finding]
    relationships: List[RelationshipEdge]
    coverage: CoverageMetrics
    content_summary: Dict[str, Dict[str, Any]]
    playback_summary: Dict[str, Any]
    incomplete_items: List[str]
    warnings: List[str]
    deletion_note: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
