import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import demo_causal_recovery  # noqa: E402


def test_end_to_end_demo_reconstructs_restores_verifies_and_proposes_prevention(tmp_path, capsys):
    out = tmp_path / "summary.json"
    assert demo_causal_recovery.main(["--approve", "--json", str(out)]) == 0
    summary = json.loads(out.read_text())
    assert summary["label"].startswith("SIMULATED")
    assert summary["confidence"] == "high"
    assert {"WRITE_THEN_EXECUTE", "PERSISTENCE_WRITE", "MASS_FILE_CHANGE"} <= set(summary["findings"])
    assert summary["restored_and_verified"] and summary["documents_intact_after_restore"]
    assert summary["ledger_ok"] and summary["journal_ok"]
    assert "quarantine_file" in summary["prevention"] and summary["rules_proposed"] >= 1
    assert "isolate_host" not in summary["prevention"]
