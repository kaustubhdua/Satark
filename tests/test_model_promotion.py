import json
import shutil
import tempfile
import unittest
from pathlib import Path

from ml.promote import GateError, check_candidate, promote, rollback

GOOD_METRICS = {"test_roc_auc": 0.95, "at_high_threshold": {"false_positive_rate": 0.01, "recall": 0.80, "precision": 0.97}}


def candidate(**over):
    model = {"name": "satark-email-v3", "kind": "binary-token-logistic-regression", "weights": {"a": 1.0},
             "thresholds": {"elevated": 0.0, "high": 2.0}, "metrics": json.loads(json.dumps(GOOD_METRICS)),
             "training": {"source": "Apache SpamAssassin (Apache-2.0)", "license_policy": "Apache-2.0 only",
                          "file_sha256": "a" * 64, "split": "StratifiedGroupKFold; disjoint sender-domain groups"}}
    model.update(over)
    return model


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.models, self.web = self.root / "ml" / "models", self.root / "web" / "src" / "lib" / "models"
        self.models.mkdir(parents=True)
        self.web.mkdir(parents=True)
        old = candidate(name="satark-email-v2")
        old_bytes = json.dumps(old).encode()
        (self.models / "email-v2.json").write_bytes(old_bytes)
        import hashlib
        registry = {"schema_version": 1, "updated_at": "2026-01-01", "models": [{
            "name": "satark-email-v2", "task": "email-phishing", "version": "2.0.0", "status": "production",
            "artifact": "ml/models/email-v2.json", "sha256": hashlib.sha256(old_bytes).hexdigest(),
            "previous_version": None}]}
        (self.models / "registry.json").write_text(json.dumps(registry))
        self.path = self.root / "cand.json"

    def run_promote(self, model, **kwargs):
        self.path.write_text(json.dumps(model))
        args = dict(task="email-phishing", name="satark-email-v3", version="3.0.0", reviewer="Reviewer",
                    note="retrained", models_dir=self.models, web_dir=self.web)
        args.update(kwargs)
        return promote(self.path, **args)

    def test_dry_run_changes_nothing_and_apply_promotes_with_archive_and_audit(self):
        result = self.run_promote(candidate())
        self.assertFalse(result["applied"])
        self.assertTrue((self.models / "email-v2.json").is_file())
        self.run_promote(candidate(), apply=True)
        registry = json.loads((self.models / "registry.json").read_text())
        self.assertEqual(registry, json.loads((self.web / "registry.json").read_text()))
        states = {m["name"]: m["status"] for m in registry["models"]}
        self.assertEqual(states, {"satark-email-v2": "superseded", "satark-email-v3": "production"})
        self.assertTrue((self.models / "archive" / "email-v2.json").is_file())
        self.assertEqual(len((self.models / "promotions.jsonl").read_text().splitlines()), 1)
        self.assertTrue((self.web / "email-v3.json").is_file())

    def test_rollback_restores_previous_artifact(self):
        self.run_promote(candidate(), apply=True)
        rollback("email-phishing", "Reviewer", apply=True, models_dir=self.models, web_dir=self.web)
        registry = json.loads((self.models / "registry.json").read_text())
        states = {m["name"]: m["status"] for m in registry["models"]}
        self.assertEqual(states["satark-email-v2"], "production")
        self.assertEqual(states["satark-email-v3"], "rolled_back")
        self.assertTrue((self.models / "email-v2.json").is_file())
        self.assertFalse((self.models / "email-v3.json").exists())

    def test_blockers(self):
        cases = {
            "no provenance": candidate(training={"split": "dedup", "file_sha256": "a" * 64, "license_policy": "MIT"}),
            "no licence": candidate(training={"source": "scraped", "split": "dedup", "file_sha256": "a" * 64}),
            "unverified licence": candidate(training={"source": "MIT mirror (unverified upstream licence)", "split": "dedup", "file_sha256": "a" * 64}),
            "no hash": candidate(training={"source": "x MIT", "split": "dedup"}),
            "high fpr": candidate(metrics={"test_roc_auc": 0.9, "at_high_threshold": {"false_positive_rate": 0.2, "recall": 0.9}}),
            "too good": candidate(metrics={"test_roc_auc": 0.999, "at_high_threshold": {"false_positive_rate": 0.001, "recall": 0.99}}),
            "thresholds": candidate(thresholds={"elevated": 3.0, "high": 1.0}),
        }
        for label, model in cases.items():
            with self.subTest(label), self.assertRaises(GateError):
                self.run_promote(model)

    def test_regression_needs_reason_and_high_metric_needs_review(self):
        worse = candidate(metrics={"test_roc_auc": 0.90, "at_high_threshold": {"false_positive_rate": 0.01, "recall": 0.80}})
        with self.assertRaisesRegex(GateError, "regression"):
            self.run_promote(worse)
        self.assertFalse(self.run_promote(worse, allow_regression="smaller but cleaner data")["applied"])
        too_good = candidate(metrics={"test_roc_auc": 0.998, "at_high_threshold": {"false_positive_rate": 0.001, "recall": 0.99}})
        with self.assertRaisesRegex(GateError, "suspiciously high"):
            self.run_promote(too_good)
        self.assertFalse(self.run_promote(too_good, ack_high_metric="grouped split, no shared senders")["applied"])

    def test_reviewer_and_name_are_required(self):
        with self.assertRaises(GateError):
            self.run_promote(candidate(), reviewer=" ")
        with self.assertRaisesRegex(GateError, "already exists"):
            self.run_promote(candidate(name="satark-email-v2"), name="satark-email-v2")

    def test_check_candidate_on_real_production_models_has_no_blockers(self):
        root = Path(__file__).resolve().parents[1]
        for name in ("url-host-v3", "message-v2", "email-v2"):
            report = check_candidate(json.loads((root / "ml/models" / f"{name}.json").read_text()), None)
            self.assertEqual(report["blockers"], [], name)


if __name__ == "__main__":
    unittest.main()
