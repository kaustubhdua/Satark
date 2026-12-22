import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import evaluate_causal_engine as evaluation  # noqa: E402


def test_small_evaluation_runs_offline_and_keeps_its_guarantees(tmp_path):
    out = tmp_path / "eval.json"
    assert evaluation.main(["--per-family", "3", "--recovery-runs", "2", "--skip-overhead", "--json", str(out)]) == 0
    import json
    report = json.loads(out.read_text())
    assert report["label"].startswith("CONSTRUCTED SCENARIOS")
    assert report["tamper_resistance"]["detected_or_refused"] == report["tamper_resistance"]["attempts"]
    assert report["recovery"]["fully_successful"] == report["recovery"]["runs"]
    assert report["recovery"]["honest_edits_preserved"] == report["recovery"]["runs"]
    detection = report["detection"]
    # Release gate: the causal engine must not fall below the single-event baseline on these scenarios.
    assert detection["causal_engine_medium_or_high"]["false_positive_rate"] <= detection["event_by_event"]["false_positive_rate"]
    assert detection["causal_engine_medium_or_high"]["recall"] >= detection["event_by_event"]["recall"]
