import json
import shutil
import tempfile
import unittest
from pathlib import Path

from file_guard.intel_pack import PackError, PackManager, build_pack, generate_keypair
from file_guard.intelligence import ThreatIntelligenceStore

BAD = "a" * 64
GOOD = "b" * 64
NOW = 1_800_000_000


class IntelPackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.key_file = self.tmp / "publisher.key"
        self.public = generate_keypair(self.key_file)
        self.private = self.key_file.read_text()
        self.manager = PackManager(self.tmp / "install", [self.public])

    def pack(self, name, version, rows=None, **kwargs):
        src = self.tmp / f"src-{name}"
        src.mkdir()
        (src / "hashes.csv").write_text("sha256,label,family\n" + (rows or f"{BAD},malicious,test\n{GOOD},benign,\n"))
        (src / "rules.yar").write_text('rule T { strings: $a = "x" condition: $a }\n')
        return build_pack(src, self.tmp / name, private_key_hex=self.private, pack_id="satark-test",
                          version=version, publisher="tests", now=NOW, **kwargs), self.tmp / name

    def test_install_activates_and_looks_up_offline(self):
        _, pack = self.pack("v1", 1)
        record = self.manager.install(pack, now=NOW)
        active = self.manager.active(now=NOW)
        self.assertEqual(record["version"], 1)
        self.assertEqual(ThreatIntelligenceStore(active["hash_db"]).lookup(BAD)["label"], "malicious")
        self.assertTrue(active["rules"].is_file())

    def test_untrusted_key_tampering_expiry_and_extra_files_are_refused(self):
        _, pack = self.pack("v1", 1)
        other = PackManager(self.tmp / "other", [generate_keypair(self.tmp / "other.key")])
        with self.assertRaisesRegex(PackError, "trust"):
            other.install(pack, now=NOW)
        (pack / "hashes.csv").write_text("sha256,label\n" + f"{BAD},benign\n")
        with self.assertRaisesRegex(PackError, "signed hash"):
            self.manager.install(pack, now=NOW)
        _, pack2 = self.pack("v2", 2)
        with self.assertRaisesRegex(PackError, "expired"):
            self.manager.install(pack2, now=NOW + 91 * 86400)
        _, pack3 = self.pack("v3", 3)
        (pack3 / "extra.sh").write_text("x")
        with self.assertRaisesRegex(PackError, "not list"):
            self.manager.install(pack3, now=NOW)
        _, pack4 = self.pack("v4", 4)
        sig = (pack4 / "manifest.sig")
        sig.write_text(("0" if sig.read_text()[0] != "0" else "1") + sig.read_text()[1:])
        with self.assertRaisesRegex(PackError, "signature"):
            self.manager.install(pack4, now=NOW)
        self.assertIsNone(self.manager.active(now=NOW))

    def test_revoked_key_and_downgrade_are_refused(self):
        _, pack1 = self.pack("v1", 1)
        _, pack2 = self.pack("v2", 2)
        revoked = PackManager(self.tmp / "r", [self.public], revoked_key_ids={json.loads((pack1 / "manifest.json").read_text())["key_id"]})
        with self.assertRaisesRegex(PackError, "revoked"):
            revoked.install(pack1, now=NOW)
        self.manager.install(pack2, now=NOW)
        with self.assertRaisesRegex(PackError, "rollback protection"):
            self.manager.install(pack1, now=NOW)

    def test_update_rollback_and_last_known_good_after_corruption(self):
        _, pack1 = self.pack("v1", 1)
        _, pack2 = self.pack("v2", 2, rows=f"{GOOD},malicious,newer\n")
        self.manager.install(pack1, now=NOW)
        self.manager.install(pack2, now=NOW)
        self.assertEqual(self.manager.status(NOW)["active_version"], 2)
        current_dir = self.tmp / "install/versions/satark-test-2"
        (current_dir / "hashes.csv").write_text("sha256,label\ncorrupted\n")
        fallback = self.manager.active(now=NOW)
        self.assertEqual(fallback["source"], "last_known_good")
        self.assertEqual(fallback["manifest"]["version"], 1)
        self.manager.rollback(now=NOW)
        self.assertEqual(self.manager.status(NOW)["active_version"], 1)

    def test_tampered_lookup_database_is_not_used(self):
        _, pack1 = self.pack("v1", 1)
        self.manager.install(pack1, now=NOW)
        database = self.tmp / "install/versions/satark-test-1/intel.sqlite"
        database.write_bytes(database.read_bytes() + b"x")
        self.assertIsNone(self.manager.active(now=NOW))

    def test_failed_install_leaves_current_version_untouched(self):
        _, pack1 = self.pack("v1", 1)
        self.manager.install(pack1, now=NOW)
        _, pack2 = self.pack("v2", 2, rows="not-a-hash,malicious\n")
        with self.assertRaises(PackError):
            self.manager.install(pack2, now=NOW)
        self.assertEqual(self.manager.status(NOW)["active_version"], 1)
        self.assertFalse(list((self.tmp / "install").glob(".stage-*")))


if __name__ == "__main__":
    unittest.main()
