"""Emit a bounded, value-redacted static audit of JADX Java sources.

The audit records method names, framework call families, JSON property names, and
same-class call edges. It never emits URL literals, request values, credentials,
cookies, tokens, or raw source excerpts. It does not execute the APK.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

METHOD_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:public|protected|private|static|final|synchronized|native|abstract|strictfp)\s+)*"
    r"(?:[\w.$<>?,\[\] \t]+)\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]*)\)\s*(?:throws\s+[\w.$, \t]+)?\{"
)
CLASS_RE = re.compile(r"\b(?:class|interface|enum)\s+([A-Za-z_$][\w$]*)")
CALL_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
JSON_KEY_RE = re.compile(
    r"\.\s*(getString|optString|getInt|optInt|getLong|optLong|getBoolean|optBoolean|"
    r"getJSONArray|optJSONArray|getJSONObject|optJSONObject|get)\s*\(\s*['\"]([A-Za-z0-9_.-]{1,64})['\"]"
)
SENSITIVE_KEY_RE = re.compile(r"(token|password|passwd|secret|authorization|cookie|session|api[_-]?key|private)", re.I)

CALL_FAMILIES = {
    "WEBVIEW_LOAD": r"\b(?:loadUrl|postUrl|evaluateJavascript)\s*\(",
    "WEBVIEW_INTERCEPT": r"\b(?:shouldInterceptRequest|shouldOverrideUrlLoading)\s*\(",
    "FIREBASE_REMOTE_CONFIG": r"\b(?:FirebaseRemoteConfig|getInstance\(\)\.getString)\b",
    "FIREBASE_DATABASE": r"\b(?:FirebaseDatabase|FirebaseFirestore)\b",
    "JSON_OBJECT": r"\b(?:JSONObject|JSONArray|JsonObject|JsonArray)\b",
    "HTTP_URL_CONNECTION": r"\b(?:HttpURLConnection|URL\.openConnection)\b",
    "OKHTTP": r"\b(?:OkHttpClient|Request\.Builder)\b|\.newCall\s*\(",
    "RETROFIT": r"\b(?:Retrofit|@GET|@POST|@Query)\b",
    "NATIVE_JNI": r"\b(?:System\.loadLibrary|native\s+\w+)\b",
    "PREFERENCES": r"\b(?:SharedPreferences|getSharedPreferences)\b",
}

DOMAIN_KEYS = {
    "CATEGORIES": {"cat_name", "cat_id", "category_name", "category_id", "genre_id", "genre_name"},
    "CHANNELS": {"channel_id", "channel_name", "channel_title", "stream_id"},
    "MOVIES": {"movie_id", "movie_name", "movie_title", "film_id", "film_title"},
    "SERIES": {"series_id", "series_name", "tvshow_id", "season_id"},
    "EPISODES": {"episode_id", "episode_name", "episode_number", "ep_list"},
    "SEARCH": {"search_query", "search_term", "query_text"},
    "DETAILS": {"synopsis", "overview", "detail_text", "description"},
    "LIVE_TV": {"live_url", "stream_url", "channel_url", "stream_type"},
}


def _matching_brace(source: str, opening: int) -> int | None:
    depth = 0
    i = opening
    state = "code"
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line_comment"; i += 2; continue
            if ch == "/" and nxt == "*":
                state = "block_comment"; i += 2; continue
            if ch == '"':
                state = "string"; i += 1; continue
            if ch == "'":
                state = "char"; i += 1; continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i
        elif state == "line_comment":
            if ch == "\n":
                state = "code"
        elif state == "block_comment":
            if ch == "*" and nxt == "/":
                state = "code"; i += 2; continue
        elif state in ("string", "char"):
            if ch == "\\":
                i += 2; continue
            if (state == "string" and ch == '"') or (state == "char" and ch == "'"):
                state = "code"
        i += 1
    return None


def audit_source_file(path: Path, root: Path) -> dict[str, Any] | None:
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    class_match = CLASS_RE.search(source)
    if not class_match:
        return None
    class_name = class_match.group(1)
    methods: list[dict[str, Any]] = []
    declared: set[str] = set()
    for match in METHOD_RE.finditer(source):
        name = match.group(1)
        opening = match.end() - 1
        closing = _matching_brace(source, opening)
        if closing is None:
            continue
        body = source[opening + 1:closing]
        line = source.count("\n", 0, match.start()) + 1
        declared.add(name)
        families = sorted(
            family for family, pattern in CALL_FAMILIES.items()
            if re.search(pattern, body)
        )
        keys = sorted({
            key for _, key in JSON_KEY_RE.findall(body)
            if not SENSITIVE_KEY_RE.search(key)
        })
        domains = sorted(
            domain for domain, candidates in DOMAIN_KEYS.items()
            if set(keys).intersection(candidates)
        )
        calls = sorted({
            call for call in CALL_RE.findall(body)
            if call not in {name, "if", "for", "while", "switch", "catch", "return", "new", "synchronized"}
        })
        methods.append({
            "name": name,
            "line": line,
            "framework_call_families": families,
            "json_property_names": keys[:80],
            "domain_candidates": domains,
            "same_class_call_candidates": calls[:100],
        })
    method_names = {item["name"] for item in methods}
    edges = []
    for item in methods:
        for target in item["same_class_call_candidates"]:
            if target in method_names and target != item["name"]:
                edges.append({"caller": item["name"], "callee": target})
    relative = path.relative_to(root).as_posix()
    return {
        "class_name": class_name,
        "source_file": relative,
        "method_count": len(methods),
        "methods": methods[:160],
        "same_class_call_edges": edges[:300],
    }


def build_audit(root: Path) -> dict[str, Any]:
    records = []
    for path in sorted(root.rglob("*.java")):
        record = audit_source_file(path, root)
        if record and (
            any(m["framework_call_families"] or m["json_property_names"] for m in record["methods"])
            or re.search(r"(Start|Main|WebView|Worker|Service|Activity)", record["class_name"], re.I)
        ):
            records.append(record)
        if len(records) >= 500:
            break
    summary: dict[str, int] = {}
    for record in records:
        for method in record["methods"]:
            for family in method["framework_call_families"]:
                summary[family] = summary.get(family, 0) + 1
    return {
        "schema": "hama.cs3.jadx-static-audit/v1",
        "analysis_boundary": "STATIC_ONLY_NO_APK_EXECUTION",
        "redaction": "No URL literals, request values, credentials, cookies, tokens, or raw source excerpts are emitted.",
        "source_file_count": len(list(root.rglob("*.java"))),
        "relevant_class_count": len(records),
        "framework_call_family_method_counts": dict(sorted(summary.items())),
        "classes": records,
        "limitations": [
            "Method and same-class call relationships are static candidates, not proof of runtime reachability.",
            "JSON property names do not prove a content domain unless corroborated by request/response semantics.",
            "No endpoints, authentication values, session values, or playback URLs are inferred.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("sources", type=Path, help="JADX sources directory")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not args.sources.is_dir():
        raise SystemExit(f"JADX sources directory not found: {args.sources}")
    result = build_audit(args.sources)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "source_file_count": result["source_file_count"],
        "relevant_class_count": result["relevant_class_count"],
        "framework_call_family_method_counts": result["framework_call_family_method_counts"],
        "output": str(args.out),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
