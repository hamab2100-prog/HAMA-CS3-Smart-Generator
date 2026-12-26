from pathlib import Path

from scripts.jadx_static_audit import audit_source_file, build_audit


def test_audit_records_method_level_webview_and_json_evidence_without_values(tmp_path):
    source = tmp_path / "p000" / "C100.java"
    source.parent.mkdir()
    source.write_text(
        '''
        package p000;
        class C100 {
            public void loadHome(String address) {
                webView.loadUrl(address);
                FirebaseRemoteConfig.getInstance().getString("website");
            }
            private JSONArray readCategories(JSONObject payload) {
                String name = payload.getString("cat_name");
                String id = payload.getString("cat_id");
                return payload.getJSONArray("items");
            }
        }
        ''',
        encoding="utf-8",
    )

    result = audit_source_file(source, tmp_path)
    assert result is not None
    methods = {item["name"]: item for item in result["methods"]}
    assert "WEBVIEW_LOAD" in methods["loadHome"]["framework_call_families"]
    assert "FIREBASE_REMOTE_CONFIG" in methods["loadHome"]["framework_call_families"]
    assert methods["readCategories"]["domain_candidates"] == ["CATEGORIES"]
    assert methods["readCategories"]["json_property_names"] == ["cat_id", "cat_name", "items"]


def test_audit_does_not_emit_url_or_sensitive_property_values(tmp_path):
    source = tmp_path / "Api.java"
    source.write_text(
        '''
        class Api {
            public void parse(JSONObject payload) {
                String token = payload.getString("access_token");
                String title = payload.getString("title");
                String endpoint = "https://private.example/path?token=hidden";
            }
        }
        ''',
        encoding="utf-8",
    )

    result = build_audit(tmp_path)
    rendered = str(result)
    assert "https://" not in rendered
    assert "access_token" not in rendered
    assert "hidden" not in rendered
    assert "title" in rendered
