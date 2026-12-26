"""Regression tests for explicit OkHttp transport call-site evidence."""
import unittest

from analyzer.engines.jadx_engine import _has_explicit_okhttp_transport_callsite, _source_line_number


class JadxTransportEvidenceTests(unittest.TestCase):
    def test_symbol_line_number_uses_real_newlines(self):
        source = "first line\nsecond line\nneedle"
        self.assertEqual(_source_line_number(source, source.index("needle")), 3)

    def test_new_call_is_explicit_transport_evidence(self):
        source = """
            import okhttp3.OkHttpClient;
            class Api {
                void fetch() {
                    client.newCall(request).enqueue(callback);
                }
            }
        """
        self.assertTrue(_has_explicit_okhttp_transport_callsite(source))

    def test_unrelated_execute_does_not_count_as_okhttp_transport(self):
        source = """
            import okhttp3.OkHttpClient;
            class Api {
                void execute() { task.execute(); }
            }
        """
        self.assertFalse(_has_explicit_okhttp_transport_callsite(source))

    def test_typed_okhttp_call_execution_is_evidence(self):
        source = """
            import okhttp3.Call;
            class Api {
                void fetch() {
                    okhttp3.Call call = client.newCall(request);
                    call.execute();
                }
            }
        """
        self.assertTrue(_has_explicit_okhttp_transport_callsite(source))

    def test_generic_enqueue_without_typed_call_is_not_enough(self):
        source = """
            import okhttp3.OkHttpClient;
            class Api {
                void run() { worker.enqueue(); }
            }
        """
        self.assertFalse(_has_explicit_okhttp_transport_callsite(source))


if __name__ == "__main__":
    unittest.main()
