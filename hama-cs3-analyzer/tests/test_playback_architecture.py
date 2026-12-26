import unittest

from analyzer.engines.jadx_engine import _external_media_intent_candidate


class ExternalPlaybackIntentCandidateTests(unittest.TestCase):
    def test_explicit_media_view_handoff_is_a_candidate(self):
        source = """
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(Uri.parse(mediaUri), "video/*");
            context.startActivity(intent);
        """
        self.assertTrue(_external_media_intent_candidate(source))

    def test_audio_media_handoff_is_a_candidate(self):
        source = """
            Intent intent = new Intent("android.intent.action.VIEW");
            intent.setDataAndType(uri, "audio/mpeg");
            startActivity(intent);
        """
        self.assertTrue(_external_media_intent_candidate(source))

    def test_share_or_browser_intent_is_not_a_player_candidate(self):
        source = """
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setData(Uri.parse(url));
            startActivity(intent);
        """
        self.assertFalse(_external_media_intent_candidate(source))

    def test_media_mime_without_activity_handoff_is_not_a_candidate(self):
        source = 'request.setHeader("Accept", "video/mp4");'
        self.assertFalse(_external_media_intent_candidate(source))

    def test_player_library_name_alone_is_not_a_candidate(self):
        source = "String name = \"ExoPlayer\";"
        self.assertFalse(_external_media_intent_candidate(source))


if __name__ == "__main__":
    unittest.main()
