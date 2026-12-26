"""Conservative domain hints from decompiled JSON model fields."""
import unittest

from analyzer.content_classifier import _semantic_model_hints, classify_signals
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

    def test_generic_player_field_does_not_confirm_playback(self):
        findings = classify_signals([{
            "engine": "JADX",
            "kind": "application_architecture",
            "confidence": "CONFIRMED",
            "file": "sources/p000/MediaDto.java",
            "symbol": "p000.MediaDto::json_content_mapping",
            "text": "JSON response parsing is present; observed field names: id, name, player, source, url",
        }])
        self.assertTrue(any(item.domain == ContentDomain.DATA_MODEL for item in findings))
        self.assertFalse(any(item.domain == ContentDomain.PLAYBACK for item in findings))

    def test_generic_channel_field_does_not_confirm_channel_domain(self):
        findings = classify_signals([{
            "engine": "JADX",
            "kind": "application_architecture",
            "confidence": "CONFIRMED",
            "file": "sources/p000/SportsDto.java",
            "symbol": "p000.SportsDto::json_content_mapping",
            "text": "JSON response parsing is present; observed field names: announcer, channel, competition, score",
        }])
        self.assertFalse(any(item.domain == ContentDomain.CHANNELS for item in findings))

    def test_precise_channel_model_fields_are_inferred_not_confirmed(self):
        findings = classify_signals([{
            "engine": "JADX",
            "kind": "application_architecture",
            "confidence": "CONFIRMED",
            "file": "sources/p000/ChannelDto.java",
            "symbol": "p000.ChannelDto::json_content_mapping",
            "text": "JSON response parsing is present; observed field names: channel_id, channel_name",
        }])
        channel = next(item for item in findings if item.domain == ContentDomain.CHANNELS)
        self.assertEqual(channel.confidence, Confidence.INFERRED)


    def test_media_format_symbol_reference_is_inferred_not_confirmed_playback(self):
        findings = classify_signals([{
            "engine": "JADX",
            "kind": "jadx_symbol",
            "confidence": "CONFIRMED",
            "file": "sources/p000/ContentModel.java",
            "symbol": "p000.ContentModel::m3u8",
            "text": "Symbol 'm3u8' referenced in decompiled class p000.ContentModel",
        }])
        playback = next(item for item in findings if item.domain == ContentDomain.PLAYBACK)
        self.assertEqual(playback.confidence, Confidence.INFERRED)

    def test_media_format_in_architecture_symbol_is_not_confirmed_playback(self):
        findings = classify_signals([{
            "engine": "JADX",
            "kind": "application_architecture",
            "confidence": "CONFIRMED",
            "file": "sources/p000/MediaDto.java",
            "symbol": "p000.MediaDto::m3u8",
            "text": "A media format token is referenced in a model class.",
        }])
        playback = next(item for item in findings if item.domain == ContentDomain.PLAYBACK)
        self.assertEqual(playback.confidence, Confidence.INFERRED)

    def test_non_architecture_signals_do_not_use_model_hints(self):
        hints = _semantic_model_hints({
            "kind": "jadx_symbol",
            "symbol": "obfuscated.Unknown",
            "text": "cat_name movie_id search_query",
        })
        self.assertEqual(hints, [])


if __name__ == "__main__":
    unittest.main()
