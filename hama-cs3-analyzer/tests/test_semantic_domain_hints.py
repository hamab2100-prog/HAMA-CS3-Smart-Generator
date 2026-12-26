"""Conservative domain hints from decompiled JSON model fields."""
import unittest

from analyzer.content_classifier import classify_signals
from analyzer.models import Confidence, ContentDomain


class SemanticDomainHintTests(unittest.TestCase):
    def test_explicit_category_field_is_only_an_inferred_model_hint(self):
        findings = classify_signals([{
            "engine": "JADX",
            "kind": "application_architecture",
            "confidence": "CONFIRMED",
            "file": "sources/obfuscated/CategoryDto.java",
            "symbol": "obfuscated.CategoryDto::json_content_mapping",
            "text": "JSON response parsing is present; observed field names: cat_name, cat_id",
        }])
        category = next(item for item in findings if item.domain == ContentDomain.CATEGORIES)
        self.assertEqual(category.confidence, Confidence.INFERRED)
        self.assertIn("cat_name", category.detail)

    def test_semantic_hints_do_not_create_runtime_operation_mappings(self):
        findings = classify_signals([{
            "engine": "JADX",
            "kind": "application_architecture",
            "confidence": "CONFIRMED",
            "file": "sources/obfuscated/SearchDto.java",
            "symbol": "obfuscated.SearchDto::json_content_mapping",
            "text": "JSON response parsing is present; observed field names: search_query, episode_id, synopsis",
        }])
        by_domain = {item.domain: item.confidence for item in findings}
        self.assertEqual(by_domain[ContentDomain.SEARCH], Confidence.INFERRED)
        self.assertEqual(by_domain[ContentDomain.EPISODES], Confidence.INFERRED)
        self.assertEqual(by_domain[ContentDomain.DETAILS], Confidence.INFERRED)
        self.assertFalse(any("endpoint" in item.detail.lower() for item in findings))

    def test_non_architecture_signals_do_not_use_model_hints(self):
        findings = classify_signals([{
            "engine": "JADX",
            "kind": "jadx_symbol",
            "confidence": "CONFIRMED",
            "file": "sources/obfuscated/Unknown.java",
            "symbol": "obfuscated.Unknown",
            "text": "cat_name movie_id search_query",
        }])
        self.assertFalse(any(item.domain in {
            ContentDomain.CATEGORIES, ContentDomain.MOVIES, ContentDomain.SEARCH
        } for item in findings))


if __name__ == "__main__":
    unittest.main()
