"""Cross-engine content & playback domain classifier with strict evidence provenance."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from analyzer.models import Confidence, ContentDomain, EvidenceRef, Finding
from analyzer.redactor import redact_text

_DOMAIN_RULES: List[Tuple[ContentDomain, re.Pattern[str]]] = [
    (ContentDomain.LIVE_TV, re.compile(r"\b(livetv|live_tv|livechannel|iptv|broadcast|livestream)\b|LiveChannel", re.I)),
    (ContentDomain.CHANNELS, re.compile(r"\b(channel|channels|station|tv_channel)\b", re.I)),
    (ContentDomain.CATEGORIES, re.compile(r"\b(category|categories|genre|genres|section|group)\b", re.I)),
    (ContentDomain.MOVIES, re.compile(r"\b(movie|movies|film|films|vod)\b", re.I)),
    (ContentDomain.SERIES, re.compile(r"\b(series|tvseries|show|shows|drama|season)\b", re.I)),
    (ContentDomain.EPISODES, re.compile(r"\b(episode|episodes|ep_list)\b", re.I)),
    (ContentDomain.SEARCH, re.compile(r"\b(search|query|filter|lookup)\b", re.I)),
    (ContentDomain.DETAILS, re.compile(r"\b(detail|details|synopsis|overview|metadata)\b", re.I)),
    (ContentDomain.API_CLIENT, re.compile(r"\b(retrofit|apiservice|httpclient|http_transport|okhttp|ktor|webview|request_interception|@GET|@POST|@Query|volley)\b", re.I)),
    (ContentDomain.NETWORK_REPO, re.compile(r"\b(repository|repo|datasource|remote|remote_configuration)\b", re.I)),
    (ContentDomain.DATA_MODEL, re.compile(r"\b(model|dto|entity|response|schema|json_content_mapping|gson|moshi|serialization)\b", re.I)),
    (ContentDomain.LOCAL_DATABASE, re.compile(r"\b(roomdatabase|dao|sqlite|realm|database)\b", re.I)),
    (
        ContentDomain.PLAYBACK,
        re.compile(
            r"\b(exoplayer|media3|hlsmediasource|dashmediasource|progressivemediasource|"
            r"m3u8|mpd|hls|mpegurl|vlc|ffmpeg)\b",
            re.I,
        ),
    ),
]


_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_CONTENT_DOMAINS = {
    ContentDomain.LIVE_TV, ContentDomain.CHANNELS, ContentDomain.CATEGORIES,
    ContentDomain.MOVIES, ContentDomain.SERIES, ContentDomain.EPISODES,
    ContentDomain.SEARCH, ContentDomain.DETAILS,
}


def _is_application_code_signal(signal: Dict[str, Any]) -> bool:
    """Retain generic app namespaces while excluding common third-party packages."""
    path = str(signal.get("file", "")).replace("\\", "/")
    if path.startswith("dex:"):
        # Androguard emits class_name signals only for the APK manifest package.
        return True

    dependency_prefixes = (
        "androidx/", "com/google/", "kotlin/", "kotlinx/", "java/",
        "javax/", "org/jetbrains/", "org/intellij/", "okhttp3/",
        "retrofit2/", "com/squareup/", "com/facebook/", "io/reactivex/",
    )
    if path.startswith("sources/"):
        relative = path[len("sources/"):]
        return not relative.startswith(dependency_prefixes)
    if path.startswith(("smali/", "smali_classes")):
        relative = re.sub(r"^smali(?:_classes\d+)?/", "", path)
        return not relative.startswith(dependency_prefixes)
    return False


def _normalize_for_match(text: str) -> str:
    spaced = _CAMEL_RE.sub(r"\1 \2", text)
    return re.sub(r"[._/\\:-]+", " ", spaced)


def _classify_signal(signal: Dict[str, Any]) -> List[ContentDomain]:
    kind = str(signal.get("kind", ""))
    if kind == "playback_handoff_candidate":
        # A static VIEW/URI/MIME pattern is only an inferred handoff candidate.
        return [ContentDomain.PLAYBACK]
    if kind == "webview_media_handoff_candidate":
        # A narrow WebView interception pattern remains an inferred candidate.
        return [ContentDomain.PLAYBACK]
    if kind == "custom_player_handoff_candidate":
        # A linked native decoder pipeline remains an inferred candidate.
        return [ContentDomain.PLAYBACK]
    if kind == "manifest":
        return [ContentDomain.MANIFEST]
    if kind == "native" or (
        kind == "application_architecture"
        and "native_runtime_boundary" in str(signal.get("symbol", ""))
    ):
        return [ContentDomain.NATIVE]
    # JSON field names establish a data-model fact, not a content operation.
    # Domain hints are added separately as INFERRED by _semantic_model_hints.
    if kind == "application_architecture" and "json_content_mapping" in str(signal.get("symbol", "")):
        return [ContentDomain.DATA_MODEL]
    raw_haystack = f"{signal.get('symbol', '')} {signal.get('file', '')} {signal.get('text', '')}"
    haystack = _normalize_for_match(raw_haystack)
    matched = [domain for domain, pat in _DOMAIN_RULES if pat.search(raw_haystack) or pat.search(haystack)]
    if kind in {"class_name", "jadx_symbol", "smali_class"} and not _is_application_code_signal(signal):
        matched = [domain for domain in matched if domain not in _CONTENT_DOMAINS]
    if kind == "media_hint" and ContentDomain.PLAYBACK not in matched:
        matched.append(ContentDomain.PLAYBACK)
    if kind == "asset_json" and ContentDomain.API_CLIENT not in matched and ContentDomain.DATA_MODEL not in matched:
        matched.append(ContentDomain.DATA_MODEL)
    return matched


def _semantic_model_hints(signal: Dict[str, Any]) -> List[ContentDomain]:
    """Return conservative inferred content domains from explicit JSON field names.

    These are model-shape hints only. They never establish an API operation,
    endpoint, authentication flow, or executable provider mapping.
    """
    if str(signal.get("kind", "")) != "application_architecture":
        return []
    haystack = f"{signal.get('symbol', '')} {signal.get('text', '')}".lower()
    rules = (
        (ContentDomain.CATEGORIES, r"\b(cat_name|cat_id|category_name|category_id|genre_name|genre_id)\b"),
        (ContentDomain.CHANNELS, r"\b(channel_id|channel_name|channel_title)\b"),
        (ContentDomain.MOVIES, r"\b(movie_id|movie_name|movie_title|film_id|film_title)\b"),
        (ContentDomain.SERIES, r"\b(series_id|series_name|tvshow_id|season_id)\b"),
        (ContentDomain.EPISODES, r"\b(episode_id|episode_name|episode_number|ep_list)\b"),
        (ContentDomain.SEARCH, r"\b(search_query|search_term|query_text)\b"),
        (ContentDomain.DETAILS, r"\b(synopsis|overview|detail_text|description)\b"),
        (ContentDomain.LIVE_TV, r"\b(live_url|stream_url|channel_url|stream_type)\b"),
    )
    return [domain for domain, pattern in rules if re.search(pattern, haystack)]


def classify_signals(raw_signals: List[Dict[str, Any]]) -> List[Finding]:
    """Convert raw engine signals into deduplicated, redacted, evidence-backed Findings."""
    seen: set[tuple[str, str, str]] = set()
    findings: List[Finding] = []

    for sig in raw_signals:
        kind = str(sig.get("kind", ""))
        domains = _classify_signal(sig)
        semantic_hints = _semantic_model_hints(sig)
        domains = list(dict.fromkeys(domains + semantic_hints))
        if not domains:
            continue
        engine = str(sig.get("engine", "UNKNOWN"))
        raw_conf = str(sig.get("confidence", "INFERRED")).upper()
        conf = Confidence(raw_conf) if raw_conf in Confidence.__members__ else Confidence.INFERRED
        file_path = redact_text(str(sig.get("file", "")))
        symbol = redact_text(str(sig.get("symbol", ""))) or None
        text = redact_text(str(sig.get("text", "")))

        for domain in domains:
            domain_conf = Confidence.INFERRED if (
                domain in semantic_hints
                or (domain == ContentDomain.PLAYBACK and kind not in {"playback_engine", "playback_callsite"})
                or (domain in _CONTENT_DOMAINS and kind in {"class_name", "jadx_symbol", "smali_class"})
            ) else conf
            dedupe_key = (domain.value, file_path, symbol or "")
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            findings.append(
                Finding(
                    domain=domain,
                    title=f"{domain.value}: {symbol or file_path}",
                    detail=text,
                    confidence=domain_conf,
                    engine=engine,
                    evidence=[EvidenceRef(
                        file_path=file_path,
                        symbol=symbol,
                        line=(int(sig["line"]) if isinstance(sig.get("line"), int) and sig["line"] > 0 else None),
                        snippet_redacted=text[:220],
                    )],
                    metadata={"signal_kind": kind},
                )
            )
    return findings


def summarize_content_domains(findings: List[Finding]) -> Dict[str, Dict[str, Any]]:
    """Produce per-domain status distinguishing CONFIRMED vs INFERRED vs NOT_FOUND."""
    tracked = [
        ContentDomain.LIVE_TV,
        ContentDomain.CHANNELS,
        ContentDomain.CATEGORIES,
        ContentDomain.MOVIES,
        ContentDomain.SERIES,
        ContentDomain.EPISODES,
        ContentDomain.SEARCH,
        ContentDomain.DETAILS,
    ]
    summary: Dict[str, Dict[str, Any]] = {}
    for domain in tracked:
        matched = [f for f in findings if f.domain == domain]
        confirmed = [f for f in matched if f.confidence == Confidence.CONFIRMED]
        inferred = [f for f in matched if f.confidence == Confidence.INFERRED]
        if confirmed:
            status = "CONFIRMED"
        elif inferred:
            status = "INFERRED"
        else:
            status = "UNKNOWN"
        summary[domain.value] = {
            "status": status,
            "confirmed_count": len(confirmed),
            "inferred_count": len(inferred),
            "note": (
                "Static code/manifest evidence found; runtime API/stream availability is NOT proven."
                if matched
                else "No static evidence discovered by the executed engines."
            ),
            "sample_symbols": [f.evidence[0].symbol or f.evidence[0].file_path for f in matched[:5] if f.evidence],
        }
    return summary


def summarize_playback(findings: List[Finding], libraries: List[str]) -> Dict[str, Any]:
    playback_findings = [f for f in findings if f.domain == ContentDomain.PLAYBACK]
    formats: set[str] = set()
    players: set[str] = set()

    for lib in libraries:
        if lib in ("ExoPlayer2", "AndroidX Media3"):
            players.add(lib)

    for f in playback_findings:
        blob = f"{f.title} {f.detail}".lower()
        if "m3u8" in blob or "hls" in blob or "mpegurl" in blob:
            formats.add("HLS_M3U8")
        if "mpd" in blob or "dash" in blob:
            formats.add("DASH_MPD")
        if "exoplayer" in blob:
            players.add("ExoPlayer2")
        if "media3" in blob:
            players.add("AndroidX Media3")
        if "vlc" in blob:
            players.add("VLC")
        if "ffmpeg" in blob:
            players.add("FFmpeg")

    def candidate_refs(signal_kind: str) -> List[Dict[str, Any]]:
        return [
            {
                "status": "INFERRED",
                "evidence_refs": [
                    {
                        "file": f.evidence[0].file_path,
                        "symbol": f.evidence[0].symbol,
                        "line": f.evidence[0].line,
                    }
                ] if f.evidence else [],
            }
            for f in playback_findings
            if f.metadata.get("signal_kind") == signal_kind
        ]

    external_handoff_candidates = candidate_refs("playback_handoff_candidate")
    webview_media_candidates = candidate_refs("webview_media_handoff_candidate")
    custom_player_candidates = candidate_refs("custom_player_handoff_candidate")

    return {
        "players_detected": sorted(players),
        "formats_referenced": sorted(formats),
        "external_handoff_candidates": external_handoff_candidates,
        "webview_media_candidates": webview_media_candidates,
        "custom_player_candidates": custom_player_candidates,
        "evidence_count": len(playback_findings),
        "headers_policy": "Custom headers/DRM/SSL Pinning bypasses are NOT extracted or assumed authorized.",
        "stream_validity_note": "Format or player references do NOT prove any stream URL is live or authorized.",
    }
