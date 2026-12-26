"""Source line provenance is retained when JADX evidence becomes a finding."""

from analyzer.content_classifier import classify_signals


def test_jadx_source_line_is_preserved_in_finding_evidence():
    findings = classify_signals([{
        "engine": "JADX",
        "kind": "application_architecture",
        "confidence": "CONFIRMED",
        "file": "sources/app/Api.java",
        "line": 42,
        "symbol": "app.Api::http_transport",
        "text": "An explicit OkHttp Call creation/execution site is present.",
    }])
    assert findings
    assert findings[0].evidence[0].file_path == "sources/app/Api.java"
    assert findings[0].evidence[0].line == 42


def test_invalid_source_line_is_not_recorded():
    findings = classify_signals([{
        "engine": "JADX",
        "kind": "application_architecture",
        "confidence": "CONFIRMED",
        "file": "sources/app/Api.java",
        "line": 0,
        "symbol": "app.Api::http_transport",
        "text": "An explicit OkHttp Call creation/execution site is present.",
    }])
    assert findings
    assert findings[0].evidence[0].line is None
