from pathlib import Path

from scripts.check_no_wazuh_runtime import find_violations, main


def test_repository_runtime_is_free_of_legacy_sensor_dependencies():
    assert main() == 0


def test_checker_flags_runtime_files_but_not_historical_docs(tmp_path):
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "history.md").write_text("Historical integration was removed.\\n")
    (tmp_path / "app.py").write_text("URL = 'https://legacy.example'\\n")
    (tmp_path / "compose.yml").write_text("services:\\n  legacy-manager: {}\\n")
    (tmp_path / "notes.bin").write_bytes(b"legacy")
    found = find_violations(tmp_path, ["docs/history.md", "app.py", "compose.yml", "notes.bin"])
    assert [item.split(":")[0] for item in found] == ["app.py", "compose.yml"]
