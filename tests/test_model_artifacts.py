import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ModelArtifactTests(unittest.TestCase):
    def test_web_models_are_byte_identical_to_trained_models(self):
        for name in ("url-host-v3.json", "message-v2.json", "email-v2.json", "pdf-v2.json"):
            self.assertEqual((ROOT / "ml/models" / name).read_bytes(), (ROOT / "web/src/lib/models" / name).read_bytes(), name)

    def test_parity_fixture_is_current(self):
        sys.path.insert(0, str(ROOT))
        from scripts.generate_model_parity_fixture import build
        committed = json.loads((ROOT / "web/tests/fixtures/model-parity.json").read_text(encoding="utf-8"))
        self.assertEqual(build(), committed)

    def test_models_publish_provenance_and_heldout_metrics(self):
        for name in ("email-v2.json", "pdf-v2.json"):
            model = json.loads((ROOT / "ml/models" / name).read_text())
            self.assertGreater(model["metrics"]["test_roc_auc"], 0.85)
            self.assertIn("split", model["training"], name)
            self.assertTrue(any("sha256" in key for key in model["training"]), name)
            self.assertLessEqual(model["metrics"]["at_high_threshold"]["false_positive_rate"], 0.06, name)
            self.assertLessEqual(model["thresholds"]["elevated"], model["thresholds"]["high"], name)

    def test_model_registry_matches_production_artifacts(self):
        import hashlib
        reg_ml = (ROOT / "ml/models/registry.json").read_bytes()
        reg_web = (ROOT / "web/src/lib/models/registry.json").read_bytes()
        self.assertEqual(reg_ml, reg_web)
        registry = json.loads(reg_ml)
        prod_models = [m for m in registry["models"] if m["status"] == "production"]
        self.assertEqual(len(prod_models), 4)
        for withdrawn_name in ("satark-url-host-v1", "satark-url-host-v2", "satark-image-v1", "satark-message-v1"):
            withdrawn = next(m for m in registry["models"] if m["name"] == withdrawn_name)
            self.assertEqual(withdrawn["status"], "withdrawn")
            self.assertIsNone(withdrawn["artifact"])
        for entry in registry["models"]:
            if entry["status"] in ("production", "experimental"):
                path = ROOT / entry["artifact"]
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), entry["sha256"], entry["name"])


if __name__ == "__main__":
    unittest.main()
