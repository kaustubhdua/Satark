"""Exercise the exact Python bridge embedded by the Android Chaquopy app."""
import hashlib
import importlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ANDROID_PYTHON = Path(__file__).resolve().parents[1] / "android/app/src/main/python"


def _is_file_guard(name):
    return name == "file_guard" or name.startswith("file_guard.")


# Import the Android copy in isolation, then put the desktop package back: leaving the Android folder first on the
# path made every later test import the Android mirror of file_guard (which has no desktop-only modules).
_desktop_modules = {name: module for name, module in sys.modules.items() if _is_file_guard(name)}
for _name in _desktop_modules:
    del sys.modules[_name]
sys.path.insert(0, str(ANDROID_PYTHON))
try:
    android_bridge = importlib.import_module("android_bridge")
    from file_guard.report import verify_evidence_report
finally:
    sys.path.remove(str(ANDROID_PYTHON))
    for _name in [name for name in sys.modules if _is_file_guard(name)]:
        del sys.modules[_name]
    sys.modules.update(_desktop_modules)


class AndroidBridgeTests(unittest.TestCase):
    def test_local_import_scan_history_and_clear_workflow(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload = b"%PDF-1.7 bridge fixture"
            digest = hashlib.sha256(payload).hexdigest()
            csv_data = ("sha256,label,family,file_type,dataset_date\n" +
                        digest + ",malicious,fixture,PDF,2024-12-14\n").encode("utf-8")

            csv_digest = hashlib.sha256(csv_data).hexdigest()
            with self.assertRaises(ValueError):
                android_bridge.import_csv_snapshot(
                    csv_data, "EMBER2024-test-snapshot", tmp, "0" * 64
                )
            imported = json.loads(android_bridge.import_csv_snapshot(
                csv_data, "EMBER2024-test-snapshot", tmp, csv_digest
            ))
            self.assertTrue(imported["checksum_verified"])
            self.assertEqual(imported["sha256"], csv_digest)
            self.assertEqual(imported["import"]["inserted"], 1)
            self.assertEqual(imported["stats"]["total"], 1)

            shared_path = Path(tmp) / "shared-attachment.tmp"
            shared_path.write_bytes(payload)
            scanned = json.loads(android_bridge.scan_shared_file_path(
                str(shared_path), "sample.pdf", tmp
            ))
            shared_path.unlink()
            self.assertEqual(scanned["verdict"], "Known threat")
            self.assertFalse(scanned["content_extracted"])
            self.assertFalse(scanned["executed"])
            self.assertEqual(scanned["intelligence_match"]["dataset_date"], "2024-12-14")
            self.assertEqual(scanned["report_schema"], "satark.file-guard.evidence/v1")
            self.assertTrue(verify_evidence_report(scanned))
            self.assertEqual(scanned["audit_chain"]["sequence"], 1)
            self.assertEqual(scanned["file"]["sha256"], digest)
            audit = json.loads(android_bridge.verify_scan_audit(tmp))
            self.assertTrue(audit["valid"])
            self.assertEqual(audit["entries"], 1)
            self.assertEqual(audit["verified_reports"], 1)
            self.assertEqual(scanned["snapshot"]["total"], 1)
            self.assertEqual(scanned["snapshot"]["malicious"], 1)
            self.assertFalse(scanned["processing"]["semantic_content_extracted"])

            history = json.loads(android_bridge.scan_history(tmp))
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["sha256"], digest)
            self.assertNotIn("content", history[0])
            self.assertTrue(verify_evidence_report(history[0]["report"]))
            self.assertEqual(json.loads(android_bridge.scan_history(tmp, search="sample"))[0]["sha256"], digest)
            self.assertEqual(len(json.loads(android_bridge.scan_history(tmp, verdict="Known threat"))), 1)
            self.assertEqual(json.loads(android_bridge.scan_history(tmp, verdict="Suspicious")), [])
            with self.assertRaises(ValueError):
                android_bridge.scan_history(tmp, verdict="Known safe")

            stats = json.loads(android_bridge.scan_stats(tmp))
            self.assertEqual(stats["malicious"], 1)
            self.assertEqual(stats["benign"], 0)

            android_bridge.clear_scan_history(tmp)
            android_bridge.clear_intelligence(tmp)
            self.assertEqual(json.loads(android_bridge.scan_history(tmp)), [])
            self.assertEqual(json.loads(android_bridge.scan_stats(tmp))["total"], 0)
            cleared_audit = json.loads(android_bridge.verify_scan_audit(tmp))
            self.assertTrue(cleared_audit["valid"])
            self.assertEqual(cleared_audit["entries"], 0)


if __name__ == "__main__":
    unittest.main()
