import ast
import unittest
from pathlib import Path

from ml.training_validation import validate_binary_splits


class BinarySplitValidationTests(unittest.TestCase):
    def test_every_trainer_validates_labels_before_vectorizer_or_model_fit(self):
        root = Path(__file__).resolve().parents[1]
        trainers = (
            "train_url_model.py",
            "train_message_model.py",
            "train_email_model.py",
            "train_image_model.py",
        )
        for name in trainers:
            with self.subTest(trainer=name):
                tree = ast.parse((root / "ml" / name).read_text(encoding="utf-8"))
                guard_lines = [
                    node.lineno
                    for node in ast.walk(tree)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "validate_binary_splits"
                ]
                fit_lines = [
                    node.lineno
                    for node in ast.walk(tree)
                    if isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "fit"
                ]
                self.assertEqual(len(guard_lines), 1)
                self.assertTrue(fit_lines)
                self.assertLess(guard_lines[0], min(fit_lines))

    def test_accepts_balanced_and_imbalanced_binary_splits(self):
        result = validate_binary_splits({"train": [0, 0, 1, 1, 1], "test": [0, 0, 1, 1]})
        self.assertEqual(result["train"], {0: 2, 1: 3})

    def test_rejects_empty_single_class_and_too_small_splits(self):
        for split in ({"test": []}, {"test": [0, 0]}, {"test": [0, 1]}):
            with self.subTest(split=split), self.assertRaises(ValueError):
                validate_binary_splits(split, min_per_class=2)

    def test_rejects_invalid_labels_and_coercions(self):
        for values in ([0, 1, 2], [0, 1.5], [0, "1"], [False, 1]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                validate_binary_splits({"train": values})

    def test_rejects_invalid_minimum(self):
        with self.assertRaises(ValueError):
            validate_binary_splits({"train": [0, 1]}, min_per_class=0)


if __name__ == "__main__":
    unittest.main()
