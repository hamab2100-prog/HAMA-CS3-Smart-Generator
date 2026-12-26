"""Evidence-bounded Android component and dependency mapping.

Consumes normalized static analyzer output only. It never executes packages,
contacts services, extracts secrets, or treats class-name heuristics as runtime facts.
"""
from __future__ import annotations

import re
from typing import Any

_COMPONENT_KEYS = {
    "activities": "ACTIVITY",
    "services": "SERVICE",
    "receivers": "RECEIVER",
    "providers": "PROVIDER",
}

_ROLE_RULES = {
    "ACTIVITY": [
        (r"(start|splash|launch)", "STARTUP"),
        (r"(main|home)", "MAIN_SHELL"),
        (r"(login|auth|sign)", "AUTHENTICATION_UI"),
        (r"(player|playback|video)", "PLAYER_UI"),
        (r"(category|catalog|channel|movie|series)", "CONTENT_UI"),
    ],
    "SERVICE": [
        (r"(firebase|messaging|push)", "PUSH_MESSAGING"),
        (r"(worker|work|sync|download)", "BACKGROUND_WORK"),
        (r"(player|playback|media)", "MEDIA_SERVICE"),
    ],
    "RECEIVER": [
        (r"(boot)", "BOOT_EVENT"),
        (r"(package|install|replace)", "PACKAGE_EVENT"),
        (r"(notification|message)", "NOTIFICATION_EVENT"),
    ],
    "PROVIDER": [
        (r"(file|share)", "FILE_SHARING"),
        (r"(media)", "MEDIA_ACCESS"),
    ],
}

_DEPENDENCY_RULES = {
    "NETWORKING": (r"(okhttp|retrofit|volley|ktor|httpurlconnection|graphql)",),
    "LOCAL_PERSISTENCE": (r"(room|sqlite|realm|datastore|sharedpreferences)",),
    "IMAGE_LOADING": (r"(glide|picasso|coil)",),
    "EMBEDDED_PLAYBACK": (r"(exoplayer|media3|ijkplayer|vlc)",),
    "WEB_CONTENT": (r"(android\.webkit|webview|chromium)",),
    "PUSH_MESSAGING": (r"(firebase.*messaging|firebase.*iid)",),
    "NATIVE_CRYPTO": (r"(crypto_jni|boringssl|openssl)",),
    "ANDROID_UI": (r"(androidx\.appcompat|androidx\.compose|recyclerview|material)",),
}


def _records(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _name(item: Any) -> str:
    if isinstance(item, str):
        return item.strip()
    if isinstance(item, dict):
        for key in ("class_name", "name", "component", "value"):
            candidate = item.get(key)
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
    return ""


def _role(kind: str, name: str) -> str:
    simple = name.rsplit(".", 1)[-1].lower()
    for pattern, role in _ROLE_RULES.get(kind, []):
        if re.search(pattern, simple):
            return role
    return "UNCLASSIFIED"


def build_android_component_map(report: dict[str, Any]) -> dict[str, Any]:
    """Return component/dependency candidates without exposing raw finding text."""
    apk = report.get("apk") if isinstance(report.get("apk"), dict) else {}
    components: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    for key, kind in _COMPONENT_KEYS.items():
        for item in _records(apk.get(key)):
            name = _name(item)
            if not name:
                continue
            identity = (kind, name)
            if identity in seen:
                continue
            seen.add(identity)
            role = _role(kind, name)
            components.append({
                "kind": kind,
                "name": name,
                "candidate_role": role,
                "classification": "NAME_HEURISTIC" if role != "UNCLASSIFIED" else "STRUCTURAL_ONLY",
                "confidence": "INFERRED" if role != "UNCLASSIFIED" else "UNKNOWN",
            })

    libraries = [str(value) for value in _records(apk.get("libraries"))]
    library_text = " ".join(libraries).lower()
    dependencies = []
    for capability, patterns in _DEPENDENCY_RULES.items():
        matches = [lib for lib in libraries if any(re.search(pattern, lib.lower()) for pattern in patterns)]
        if matches:
            dependencies.append({
                "capability": capability,
                "matched_reference_count": len(matches),
                "confidence": "INFERRED",
            })

    findings = _records(report.get("findings"))
    observed_domains = sorted({
        str(item.get("domain", "")).upper()
        for item in findings if isinstance(item, dict) and item.get("domain")
    })
    return {
        "schema": "hama.cs3.android-component-map/v1",
        "analysis_boundary": "STATIC_ONLY",
        "components": components,
        "component_count": len(components),
        "dependency_capabilities": dependencies,
        "observed_finding_domains": observed_domains,
        "limitations": [
            "Component roles are name-based candidates and do not establish runtime reachability.",
            "Dependency matches indicate references, not proof that a library is active.",
            "No endpoints, credentials, headers, payloads, or raw finding excerpts are emitted.",
        ],
    }
