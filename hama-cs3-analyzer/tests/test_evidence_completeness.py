"""Application evidence coverage must not be confused with pipeline completion."""

from analyzer.orchestrator import _build_evidence_completeness


def test_all_unknown_domains_report_zero_confirmed_evidence():
    result = _build_evidence_completeness({})
    assert result["tracked_domain_count"] == 8
    assert result["confirmed_domain_count"] == 0
    assert result["inferred_domain_count"] == 0
    assert result["unknown_domain_count"] == 8
    assert result["confirmed_domain_coverage_pct"] == 0.0


def test_inferred_domains_do_not_count_as_confirmed_operations():
    result = _build_evidence_completeness({
        "CATEGORIES": {"status": "INFERRED"},
        "LIVE_TV": {"status": "UNKNOWN"},
        "CHANNELS": {"status": "CONFIRMED"},
    })
    assert result["confirmed_domain_count"] == 1
    assert result["inferred_domain_count"] == 1
    assert result["unknown_domain_count"] == 6
    assert result["confirmed_domain_coverage_pct"] == 12.5
    assert result["domain_statuses"]["CATEGORIES"] == "INFERRED"
    assert "not confirmed provider operations" in result["interpretation"]


def test_domain_statuses_are_case_normalized_and_unknown_values_stay_unknown():
    result = _build_evidence_completeness({
        "MOVIES": {"status": "confirmed"},
        "SEARCH": {"status": "not_found"},
    })
    assert result["confirmed_domain_count"] == 1
    assert result["unknown_domain_count"] == 7
    assert result["domain_statuses"]["SEARCH"] == "NOT_FOUND"
