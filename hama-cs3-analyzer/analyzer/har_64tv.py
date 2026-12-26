"""Import authorized HAR response captures into a conservative 64 TV catalog report.

Only response bodies supplied by the user are parsed. This module never makes
network requests and never stores request/response headers or session secrets.
"""
from __future__ import annotations

import base64
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

MAX_HAR_BYTES = 64 * 1024 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_ENTRIES = 20_000
SECRET = re.compile(r"(authorization|cookie|token|secret|password|api[_-]?key|session)", re.I)

DOMAIN_KEYS = {
    "categories": {"categories", "category_list", "genres"},
    "channels": {"channels", "live_channels", "livetv", "live_tv"},
    "movies": {"movies", "movie_list", "films"},
    "series": {"series", "tvshows", "shows"},
    "seasons": {"seasons"},
    "episodes": {"episodes", "episode_list"},
}
FIELD_ALIASES = {
    "id": ("id", "channel_id", "movie_id", "series_id", "episode_id", "stream_id"),
    "name": ("name", "title", "label", "channel_name"),
    "description": ("description", "overview", "plot", "summary"),
    "logo": ("logo", "logo_url", "icon", "icon_url", "thumbnail", "thumb"),
    "poster": ("poster", "poster_url", "cover", "cover_url"),
    "backdrop": ("backdrop", "backdrop_url", "fanart", "background"),
    "stream_url": ("stream_url", "streamurl", "play_url", "playurl", "video_url", "stream"),
    "category_id": ("category_id", "cat_id", "genre_id"),
    "year": ("year", "release_year"),
    "duration": ("duration", "runtime"),
    "parent_id": ("series_id", "season_id", "parent_id"),
}
URL_FIELDS = {"logo", "poster", "backdrop", "stream_url"}


def _has_secret_query(url: str) -> bool:
    try:
        return any(SECRET.search(key) for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True))
    except ValueError:
        return True


def _safe_https_url(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 4096:
        return None
    try:
        parsed = urlsplit(value.strip())
    except ValueError:
        return None
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        return None
    if _has_secret_query(value):
        return None
    return value.strip()


def _domain_for(key: str, endpoint_path: str) -> str | None:
    key = key.lower()
    for domain, aliases in DOMAIN_KEYS.items():
        if key in aliases:
            return domain
    path = endpoint_path.lower()
    for domain, aliases in DOMAIN_KEYS.items():
        if domain.rstrip("s") in path or any(alias.replace("_", "") in path.replace("_", "") for alias in aliases):
            return domain
    return None


def _walk_arrays(value: Any, path: str = "$"):
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, list):
                yield str(key), child, path + "." + str(key)
            yield from _walk_arrays(child, path + "." + str(key))
    elif isinstance(value, list):
        for index, child in enumerate(value[:100]):
            if isinstance(child, (dict, list)):
                yield from _walk_arrays(child, path + f"[{index}]")


def _normalize_record(record: dict[str, Any]) -> dict[str, Any]:
    lowered = {str(key).lower(): value for key, value in record.items()}
    result: dict[str, Any] = {}
    for output, aliases in FIELD_ALIASES.items():
        for alias in aliases:
            value = lowered.get(alias)
            if value is None or isinstance(value, (dict, list)):
                continue
            if output in URL_FIELDS:
                safe = _safe_https_url(value)
                if safe:
                    result[output] = safe
            elif isinstance(value, (str, int, float, bool)):
                result[output] = str(value)[:1000] if isinstance(value, str) else value
            break
    # Keep only a small, safe subset of useful scalar metadata.
    for key in ("type", "language", "country", "rating", "season_number", "episode_number"):
        value = lowered.get(key)
        if isinstance(value, (str, int, float, bool)):
            result[key] = str(value)[:200] if isinstance(value, str) else value
    return result


def _decode_response(content: dict[str, Any]) -> str | None:
    text = content.get("text")
    if not isinstance(text, str):
        return None
    if content.get("encoding") == "base64":
        try:
            raw = base64.b64decode(text, validate=True)
        except (ValueError, base64.binascii.Error):
            return None
    else:
        raw = text.encode("utf-8", errors="replace")
    if len(raw) > MAX_RESPONSE_BYTES:
        return None
    return raw.decode("utf-8", errors="replace")


def _parse_m3u(text: str) -> list[dict[str, Any]]:
    records = []
    name = None
    logo = None
    category = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#EXTINF:"):
            attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', line))
            name = line.rsplit(",", 1)[-1].strip() or attrs.get("tvg-name")
            logo = _safe_https_url(attrs.get("tvg-logo"))
            category = attrs.get("group-title")
        elif line and not line.startswith("#"):
            stream = _safe_https_url(line)
            if name and stream:
                record = {"name": name[:300], "stream_url": stream}
                if logo:
                    record["logo"] = logo
                if category:
                    record["category"] = category[:200]
                records.append(record)
            name = logo = category = None
            if len(records) >= 10000:
                break
    return records


def enrich_report_from_har(har: dict[str, Any], base_report: dict[str, Any] | None = None) -> dict[str, Any]:
    if not isinstance(har, dict) or not isinstance(har.get("log"), dict):
        raise ValueError("Input is not a valid HAR 1.x document")
    entries = har["log"].get("entries", [])
    if not isinstance(entries, list):
        raise ValueError("HAR log.entries must be an array")
    if len(entries) > MAX_ENTRIES:
        raise ValueError("HAR entry limit exceeded")
    report = dict(base_report or {})
    if report.get("schema") == "hama.cs3.universal-analysis/v1":
        from analyzer.universal_orchestrator import universal_report_to_generator_input
        report = universal_report_to_generator_input(report)
    report.setdefault("apk", {"app_label": "Captured Android App"})
    catalog = {name: [] for name in DOMAIN_KEYS}
    for name in ("categories", "channels", "movies", "series", "seasons", "episodes"):
        catalog.setdefault(name, [])
    existing = report.get("catalog")
    if isinstance(existing, dict):
        for key in catalog:
            if isinstance(existing.get(key), list):
                catalog[key].extend(existing[key])
    operations = []
    findings = list(report.get("findings", [])) if isinstance(report.get("findings"), list) else []
    seen = {domain: set() for domain in catalog}
    for domain, records in catalog.items():
        for item in records:
            if isinstance(item, dict):
                identity = str(item.get("id") or item.get("name") or item.get("title") or "")
                if identity:
                    seen[domain].add(identity)
    accepted_responses = 0
    seen_operations = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            continue
        request = entry.get("request") if isinstance(entry.get("request"), dict) else {}
        response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
        url = request.get("url")
        method = str(request.get("method", "GET")).upper()
        status = response.get("status")
        if not isinstance(url, str) or method not in {"GET", "POST"} or not isinstance(status, int) or not 200 <= status < 300:
            continue
        try:
            parsed = urlsplit(url)
        except ValueError:
            continue
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            continue
        content = response.get("content") if isinstance(response.get("content"), dict) else {}
        body = _decode_response(content)
        if body is None:
            continue
        mime = str(content.get("mimeType", "")).lower()
        request_headers = request.get("headers", [])
        response_headers = response.get("headers", [])
        auth_required = any(
            isinstance(header, dict) and str(header.get("name", "")).lower() in {"authorization", "cookie"}
            for header in request_headers
        ) or any(
            isinstance(header, dict) and str(header.get("name", "")).lower() == "set-cookie"
            for header in response_headers
        )
        path = parsed.path or "/"
        domain = None
        parsed_json = None
        is_m3u = "#EXTM3U" in body[:2048] or "mpegurl" in mime or path.lower().endswith((".m3u", ".m3u8"))
        if is_m3u:
            domain = "channels"
            records = _parse_m3u(body)
            for category_name in sorted({str(item.get("category")) for item in records if item.get("category")}):
                category_id = "m3u-" + re.sub(r"[^a-z0-9]+", "-", category_name.lower()).strip("-")
                catalog["categories"].append({"id": category_id, "name": category_name})
            connector = "M3U"
        else:
            try:
                parsed_json = json.loads(body)
            except json.JSONDecodeError:
                continue
            arrays = list(_walk_arrays(parsed_json))
            records = []
            for key, values, _ in arrays:
                candidate_domain = _domain_for(key, path)
                if candidate_domain is None:
                    continue
                normalized = [_normalize_record(item) for item in values[:10000] if isinstance(item, dict)]
                normalized = [item for item in normalized if item]
                if normalized:
                    domain = candidate_domain
                    records.extend(normalized)
                    break
            if not records and isinstance(parsed_json, list):
                domain = _domain_for("", path)
                if domain:
                    records = [_normalize_record(item) for item in parsed_json[:10000] if isinstance(item, dict)]
                    records = [item for item in records if item]
            connector = "REST_JSON"
        if domain and records:
            for record in records:
                identity = str(record.get("id") or record.get("name") or record.get("title") or "")
                if identity and identity in seen[domain]:
                    continue
                if identity:
                    seen[domain].add(identity)
                catalog[domain].append(record)
            accepted_responses += 1
        # Query parameters are deliberately not copied into packages. If present,
        # the endpoint declaration is omitted because those parameters may be required.
        endpoint = f"https://{parsed.netloc}{path}"
        operation_key = (method, endpoint, connector)
        if not parsed.query and not parsed.fragment and parsed.hostname and path.startswith("/") and operation_key not in seen_operations:
            seen_operations.add(operation_key)
            operations.append({
                "id": f"har-{index}",
                "capability": domain.upper() if domain else "CATALOG_RESPONSE",
                "connector": connector,
                "method": method,
                "endpoint": endpoint,
                "evidence_status": "CONFIRMED",
                "auth_mode": "USER_SESSION_REQUIRED" if auth_required else "NONE",
            })
        findings.append({
            "domain": domain.upper() if domain else "NETWORK_RESPONSE",
            "title": "Successful captured response",
            "confidence": "CONFIRMED",
            "engine": "AUTHORIZED_HAR_CAPTURE",
        })
    report["catalog"] = catalog
    report["source_adapter"] = {"operations": operations}
    report["findings"] = findings[:5000]
    report["capture_summary"] = {
        "format": "HAR",
        "successful_responses_parsed": accepted_responses,
        "source_operations_confirmed": len(operations),
        "credentials_saved": False,
        "note": "Only response bodies and sanitized endpoint paths were used; headers and query values were discarded.",
    }
    return report


def ingest_har_file(har_path: str | Path, output_path: str | Path, base_report_path: str | Path | None = None) -> dict[str, Any]:
    path = Path(har_path)
    if not path.is_file() or path.stat().st_size > MAX_HAR_BYTES:
        raise ValueError("HAR file missing or exceeds 64 MiB limit")
    har = json.loads(path.read_text(encoding="utf-8"))
    base = None
    if base_report_path:
        base = json.loads(Path(base_report_path).read_text(encoding="utf-8"))
    report = enrich_report_from_har(har, base)
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report
