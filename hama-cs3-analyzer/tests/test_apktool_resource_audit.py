from scripts.apktool_resource_audit import build_audit


def test_resource_audit_finds_website_key_without_emitting_url_or_secrets(tmp_path):
    values = tmp_path / "res" / "values"
    values.mkdir(parents=True)
    (values / "strings.xml").write_text(
        '''<resources>
            <string name="website">https://site.example/catalog</string>
            <string name="api_token">do-not-export</string>
            <string name="app_name">Demo</string>
        </resources>''',
        encoding="utf-8",
    )

    report = build_audit(tmp_path)
    rendered = str(report)
    assert report["configuration_key_candidates"] == ["website"]
    assert report["url_literal_count"] == 1
    assert "https://" not in rendered
    assert "site.example" not in rendered
    assert "do-not-export" not in rendered
    assert "api_token" not in rendered
    assert report["candidates"][0]["host_fingerprints"]


def test_resource_audit_detects_remote_config_json_keys(tmp_path):
    assets = tmp_path / "assets"
    assets.mkdir()
    (assets / "remote_config.json").write_text(
        '{"website":"https://remote.example","feature_flag":true}',
        encoding="utf-8",
    )

    report = build_audit(tmp_path)
    assert "website" in report["configuration_key_candidates"]
    assert report["url_literal_count"] == 1


def test_resource_audit_ignores_layout_ids_and_embedded_license_urls(tmp_path):
    ids = tmp_path / "res" / "values"
    ids.mkdir(parents=True)
    (ids / "ids.xml").write_text(
        '''<resources>
            <item type="id" name="ghost_view" />
            <item type="id" name="nav_host_fragment_container" />
        </resources>''',
        encoding="utf-8",
    )
    (ids / "strings.xml").write_text(
        '''<resources><string name="action_website">Open website</string></resources>''',
        encoding="utf-8",
    )
    layout = tmp_path / "res" / "layout"
    layout.mkdir(parents=True)
    (layout / "mtrl_search_view.xml").write_text(
        '<FrameLayout class="com.google.android.material.internal.TouchObserverFrameLayout" />',
        encoding="utf-8",
    )
    license_dir = tmp_path / "original" / "META-INF"
    license_dir.mkdir(parents=True)
    (license_dir / "LICENSE.txt").write_text("https://example.org/license", encoding="utf-8")

    report = build_audit(tmp_path)
    assert report["configuration_key_candidates"] == []
    assert report["url_literal_count"] == 0
