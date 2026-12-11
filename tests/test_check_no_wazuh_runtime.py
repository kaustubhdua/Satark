from scripts.check_no_wazuh_runtime import find_violations, main


def test_repository_has_no_external_wazuh_runtime_dependency():
    assert main() == 0


def test_checker_flags_external_dependencies_but_allows_legacy_event_data(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "history.md").write_text("Historical integration was removed.\n")
    (tmp_path / "app.py").write_text("from wazuh_sdk import Client\n")
    (tmp_path / "compose.yml").write_text("services:\n  indexer:\n    image: wazuh/wazuh-indexer:4.9\n")
    (tmp_path / "env.example").write_text("WAZUH_API_URL=https://example.test\n")
    (tmp_path / "compat.py").write_text('provider = "wazuh-indexer"\n')
    found = find_violations(
        tmp_path,
        ["docs/history.md", "app.py", "compose.yml", "env.example", "compat.py"],
    )
    assert [item.split(":")[0] for item in found] == ["app.py", "compose.yml", "env.example"]
