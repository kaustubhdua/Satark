import json
from pathlib import Path

import pytest

from ml.datasets import manifest as m


def test_committed_manifest_matches_the_committed_files():
    recorded = json.loads(m.MANIFEST.read_text(encoding="utf-8"))
    assert m.check(recorded, m.build()) == []


def test_every_source_records_provenance_fields():
    for entry in m.build()["datasets"]:
        assert len(entry["sha256"]) == 64 and entry["rows"] > 0
        assert entry["licence"] and entry["source_url"] and entry["label_provenance"]
        assert entry["acquisition_date"] is None  # never inferred from Git history
        assert sum(entry["class_distribution"].values()) == entry["rows"]


def test_split_is_deterministic_and_content_keyed():
    assert m.split_for("same text") == m.split_for("same text")
    shares = {name: 0 for name, _ in m.SPLITS}
    for i in range(5000):
        shares[m.split_for(f"sample-{i}")] += 1
    assert 0.65 < shares["train"] / 5000 < 0.75
    assert 0.10 < shares["validation"] / 5000 < 0.20


def test_identical_content_never_crosses_splits():
    for spec in m.SOURCES.values():
        seen: dict[str, str] = {}
        for _, content in spec["reader"](m.HERE / spec["path"]):
            split = m.split_for(content)
            assert seen.setdefault(content, split) == split


def test_split_counts_add_up_to_rows():
    for entry in m.build()["datasets"]:
        total = sum(sum(c.values()) for c in entry["split"]["counts"].values())
        assert total == entry["rows"]


def test_check_detects_drift_missing_and_unknown_sources():
    built = m.build()
    assert m.check(built, built) == []
    tampered = json.loads(json.dumps(built))
    tampered["datasets"][0]["sha256"] = "0" * 64
    assert any("out of date" in p for p in m.check(tampered, built))
    assert any("missing" in p for p in m.check({"datasets": []}, built))
    extra = json.loads(json.dumps(built))
    extra["datasets"].append({"id": "ghost"})
    assert any("no longer a known source" in p for p in m.check(extra, built))


def test_cli_check_and_missing_manifest(tmp_path, monkeypatch, capsys):
    assert m.main(["--check"]) == 0
    monkeypatch.setattr(m, "MANIFEST", tmp_path / "absent.json")
    assert m.main(["--check"]) == 1
    assert "manifest.json is missing" in capsys.readouterr().err
    assert m.main(["--write"]) == 0 and (tmp_path / "absent.json").exists()


def test_uci_split_method_documents_the_feature_duplicate_key():
    entry = next(d for d in m.build()["datasets"] if d["id"] == "uci-phishing-websites-327")
    assert entry["split"]["method"].startswith(
        f"sha256('{m.SPLIT_SALT}' + NUL + 30-feature duplicate key) mod 100;"
    )

def test_uci_phishing_feature_benchmark_is_valid_and_provenanced():
    entry = next(d for d in m.build()["datasets"] if d["id"] == "uci-phishing-websites-327")
    assert entry["rows"] == 11055
    assert entry["class_distribution"] == {"-1": 4898, "1": 6157}
    assert entry["duplicate_rows"] == 5270
    assert entry["label_conflicts"] == 64
    assert entry["positive_label"] == "-1 (phishing)"
    assert entry["negative_label"] == "1 (legitimate)"
    assert entry["licence"] == "CC BY 4.0"



def test_dataset_manifest_rejects_missing_or_unknown_labels_and_empty_content():
    spec = m.SOURCES["uci-sms-spam-collection"]
    with pytest.raises(ValueError, match="dataset is empty"):
        m.validate_samples("fixture", spec, [])
    with pytest.raises(ValueError, match="missing label"):
        m.validate_samples("fixture", spec, [("", "message")])
    with pytest.raises(ValueError, match="unknown label"):
        m.validate_samples("fixture", spec, [("phishing", "message")])
    with pytest.raises(ValueError, match="empty sample content"):
        m.validate_samples("fixture", spec, [("spam", "  ")])
