import ast
import csv
import json
import re
import unittest
from collections import Counter
from pathlib import Path

from ml.datasets.download_zenodo_email import sanitize
from ml.datasets.prepare_uci import hostname


ROOT = Path(__file__).resolve().parents[1]


class DatasetPreparationTests(unittest.TestCase):
    def test_all_dataset_pipeline_scripts_parse(self):
        for script in (ROOT / "ml" / "datasets").glob("*.py"):
            with self.subTest(script=script.name):
                ast.parse(script.read_text(encoding="utf-8"), filename=str(script))

    def test_url_host_normalization_is_offline_and_rejects_invalid_inputs(self):
        self.assertEqual(hostname("https://WWW.Example.com/path?q=1"), "example.com")
        self.assertEqual(hostname("example.org"), "example.org")
        self.assertIsNone(hostname(""))
        self.assertIsNone(hostname("not a valid host !"))
        self.assertEqual(hostname("https://WWW.Example.com./path"), "example.com")
        self.assertEqual(hostname("https://bücher.example/path"), "xn--bcher-kva.example")
        self.assertEqual(hostname("http://192.0.2.10:8080/a"), "192.0.2.10")
        self.assertEqual(hostname("http://[2001:db8::1]/a"), "2001:db8::1")
        self.assertIsNone(hostname("http://999.999.999.999/"))
        self.assertIsNone(hostname("http://example..com/"))
        self.assertIsNone(hostname("http://-bad.example/"))
        self.assertIsNone(hostname("http://bad-.example/"))
        self.assertIsNone(hostname("http://example.com:99999/"))

    def test_image_corpus_dimension_guard_rejects_tiny_and_decompression_bomb_sizes(self):
        from ml.datasets.image_safety import MAX_IMAGE_PIXELS, safe_image_dimensions

        self.assertTrue(safe_image_dimensions(128, 128))
        self.assertTrue(safe_image_dimensions(4000, 4000))
        self.assertFalse(safe_image_dimensions(31, 128))
        self.assertFalse(safe_image_dimensions(128, 31))
        self.assertFalse(safe_image_dimensions(8192, 8192))
        self.assertFalse(safe_image_dimensions(0, 128))
        self.assertFalse(safe_image_dimensions(-1, 128))
        self.assertEqual(MAX_IMAGE_PIXELS, 16_000_000)

    def test_email_sanitizer_neutralizes_links_and_personal_identifiers(self):
        text, counts = sanitize(
            "Contact jane@example.com at +1 (212) 555-0199 or 8.8.8.8; "
            "verify at https://bank-login.example/path"
        )
        self.assertNotIn("jane@example.com", text)
        self.assertNotIn("+1 (212) 555-0199", text)
        self.assertNotIn("8.8.8.8", text)
        self.assertNotIn("https://bank-login.example", text)
        self.assertIn("https://redacted.invalid", text)
        self.assertEqual(counts, {"urls": 1, "emails": 1, "phones": 1, "ips": 1})

    def test_committed_sms_dataset_has_expected_labels_and_no_active_links(self):
        path = ROOT / "ml" / "datasets" / "raw" / "uci_sms_spam_collection.tsv"
        counts = Counter()
        lines = path.read_text(encoding="utf-8").splitlines()
        for line in lines:
            label, sep, message = line.partition("\t")
            self.assertTrue(sep)
            self.assertIn(label, {"ham", "spam"})
            self.assertTrue(message.strip())
            counts[label] += 1
            self.assertIsNone(re.search(r"https?://(?!redacted\.invalid)", message, re.I))
            self.assertIsNone(re.search(r"https?://https?://", message, re.I))
            email_values = re.findall(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", message, re.I)
            self.assertTrue(set(email_values).issubset({"redacted@example.invalid"}))
            self.assertIsNone(re.search(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)", message))
        self.assertEqual(len(lines), 5574)
        self.assertEqual(counts, {"ham": 4827, "spam": 747})

    def test_committed_pdf_feature_dataset_has_unique_rows_and_expected_classes(self):
        path = ROOT / "ml" / "datasets" / "raw" / "PDFMalware2022.csv"
        counts = Counter()
        names = set()
        with path.open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                self.assertIn(row["Class"], {"Malicious", "Benign"})
                self.assertNotIn(row["File name"], names)
                names.add(row["File name"])
                counts[row["Class"]] += 1
        self.assertEqual(len(names), 10025)
        self.assertEqual(counts, {"Malicious": 5557, "Benign": 4468})

    def test_pdf_catalogue_matches_the_sanitized_committed_corpus(self):
        catalogue = json.loads((ROOT / "ml" / "datasets" / "catalog.json").read_text(encoding="utf-8"))
        source = next(item for item in catalogue["sources"] if item["id"] == "cic-evasive-pdfmal-2022")
        self.assertEqual(source["samples"], 10025)
        self.assertIn("10,025 labelled feature rows", source["notes"])
        self.assertNotIn("10,026-row", source["notes"])


    def test_prepare_uci_from_local_csv_deduplicates_and_removes_ambiguous_hosts(self) -> None:
        import tempfile
        from ml.datasets.prepare_uci import prepare

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            csv_path = tmp_path / "phiusiil_sample.csv"
            csv_path.write_text(
                "URL,label\n"
                "https://phish-login.example.test/auth,0\n"
                "http://www.phish-login.example.test/verify,0\n"
                "https://clean-bank.example.org/home,1\n"
                "https://shared.example.net/a,0\n"
                "https://shared.example.net/b,1\n"
                "not a valid url at all,0\n",
                encoding="utf-8",
            )
            out_dir = tmp_path / "out"
            prov = prepare(out_dir, phiusiil_csv=csv_path)
            phish_hosts = (out_dir / "phiusiil_phishing_hosts.txt").read_text(encoding="utf-8").splitlines()
            benign_hosts = (out_dir / "phiusiil_benign_hosts.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(phish_hosts, ["phish-login.example.test"])
            self.assertEqual(benign_hosts, ["clean-bank.example.org"])
            self.assertEqual(prov["sources"]["uci_phiusiil_967"]["ambiguous_hosts_removed"], 1)
            self.assertIn("phiusiil_phishing_hosts.txt", prov["outputs"])

    def test_evaluate_models_reports_complete_metrics_for_shipped_sms_and_pdf(self) -> None:
        import importlib.util
        if importlib.util.find_spec("sklearn") is None:
            self.skipTest("scikit-learn is only installed in the ML training environment")
        import sys
        ml_dir = str(ROOT / "ml")
        if ml_dir not in sys.path:
            sys.path.insert(0, ml_dir)
        from evaluate_models import eval_pdf, eval_sms

        sms_metrics = eval_sms(ROOT / "ml" / "models" / "message-v1.json", ROOT / "ml" / "datasets" / "raw" / "uci_sms_spam_collection.tsv")
        pdf_metrics = eval_pdf(ROOT / "ml" / "models" / "pdf-v1.json", ROOT / "ml" / "datasets" / "raw" / "PDFMalware2022.csv")
        for report in (sms_metrics, pdf_metrics):
            for key in ("accuracy", "precision", "recall", "f1", "macro_f1", "roc_auc", "pr_auc", "false_positive_rate", "false_negative_rate", "brier_score", "median_latency_ms", "confusion_matrix"):
                self.assertIn(key, report)
            self.assertGreater(report["roc_auc"], 0.9)


if __name__ == "__main__":
    unittest.main()
