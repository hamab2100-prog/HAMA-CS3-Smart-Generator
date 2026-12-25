"""Structural validation for analyzer reports consumed by the CS3 generator."""
from __future__ import annotations

from typing import Any

DOMAINS = ("LIVE_TV", "CHANNELS", "CATEGORIES", "MOVIES", "SERIES", "EPISODES", "SEARCH", "DETAILS")
_STATUSES = {"CONFIRMED", "INFERRED", "UNKNOWN"}


def validate_analysis_report(report: Any) -> list[str]:
    """Return stable validation errors; never coerce malformed nested values."""
    errors: list[str] = []
    if not isinstance(report, dict):
        return ["REPORT_MUST_BE_OBJECT"]

    apk = report.get("apk")
    if not isinstance(apk, dict):
        errors.append("APK_METADATA_MUST_BE_OBJECT")
    else:
        for field in ("package_name", "app_label", "version_name", "sha256"):
            value = apk.get(field)
            if value is not None and not isinstance(value, str):
                errors.append(f"APK_FIELD_INVALID:{field}")
        digest = apk.get("sha256")
        if isinstance(digest, str) and digest and (
            len(digest) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in digest)
        ):
            errors.append("APK_SHA256_INVALID")

    summary = report.get("content_summary")
    if not isinstance(summary, dict):
        errors.append("CONTENT_SUMMARY_MUST_BE_OBJECT")
    else:
        for name in DOMAINS:
            item = summary.get(name, {})
            if not isinstance(item, dict):
                errors.append(f"CONTENT_DOMAIN_INVALID:{name}")
                continue
            status = item.get("status", "UNKNOWN")
            if not isinstance(status, str) or status.upper() not in _STATUSES:
                errors.append(f"CONTENT_STATUS_INVALID:{name}")
            for field in ("confirmed_count", "inferred_count"):
                value = item.get(field, 0)
                if type(value) is not int or value < 0:
                    errors.append(f"CONTENT_COUNT_INVALID:{name}:{field}")
            symbols = item.get("sample_symbols", [])
            if not isinstance(symbols, list) or any(not isinstance(x, str) for x in symbols):
                errors.append(f"CONTENT_SYMBOLS_INVALID:{name}")

    playback = report.get("playback_summary")
    if not isinstance(playback, dict):
        errors.append("PLAYBACK_SUMMARY_MUST_BE_OBJECT")
    else:
        for field in ("players_detected", "formats_referenced"):
            value = playback.get(field, [])
            if not isinstance(value, list) or any(not isinstance(x, str) for x in value):
                errors.append(f"PLAYBACK_LIST_INVALID:{field}")
        count = playback.get("evidence_count", 0)
        if type(count) is not int or count < 0:
            errors.append("PLAYBACK_EVIDENCE_COUNT_INVALID")

    for field in ("findings", "relationships"):
        value = report.get(field, [])
        if not isinstance(value, list):
            errors.append(f"{field.upper()}_MUST_BE_ARRAY")
        elif any(not isinstance(item, dict) for item in value):
            errors.append(f"{field.upper()}_ENTRY_MUST_BE_OBJECT")

    return sorted(set(errors))
