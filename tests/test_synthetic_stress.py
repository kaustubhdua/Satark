import json
import unittest
from pathlib import Path

from evaluation.synthetic.generate import all_rows, messages, url_hosts
from evaluation.synthetic.run import evaluate

RESULTS = Path(__file__).resolve().parents[1] / "evaluation" / "synthetic" / "results.json"


class SyntheticStressTests(unittest.TestCase):
    def test_generation_is_deterministic_labelled_and_balanced(self):
        self.assertEqual(all_rows(), all_rows())
        for rows in (url_hosts(), messages()):
            labels = [row["label"] for row in rows]
            self.assertEqual(labels.count("malicious-style"), labels.count("benign-style"))
        self.assertEqual(len({row["id"] for row in all_rows()}), len(all_rows()))

    def test_committed_results_match_a_fresh_run_and_stay_marked_synthetic(self):
        fresh = json.loads(json.dumps(evaluate(), sort_keys=True))
        committed = json.loads(RESULTS.read_text())
        self.assertEqual(committed, fresh)
        self.assertIn("SYNTHETIC", committed["disclaimer"])

    def test_synthetic_rows_are_never_part_of_a_training_or_registry_metric(self):
        registry = (Path(__file__).resolve().parents[1] / "ml" / "models" / "registry.json").read_text().lower()
        self.assertNotIn("synthetic", registry)


if __name__ == "__main__":
    unittest.main()
