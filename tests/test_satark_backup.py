from __future__ import annotations

import io
import os
import sqlite3
import tarfile
import tempfile
import unittest
from contextlib import closing
from unittest import mock
from pathlib import Path

from sqlalchemy.engine import make_url

from scripts.satark_backup import _pg_auth_env, _pg_env, _safe_member_name, create_backup, restore_backup, verify_backup


class SatarkBackupTests(unittest.TestCase):
    def _symlink_or_skip(self, link: Path, target: Path, *, target_is_directory=False):
        try:
            link.symlink_to(target, target_is_directory=target_is_directory)
        except OSError as exc:
            if os.name == "nt" and getattr(exc, "winerror", None) == 1314:
                self.skipTest("Windows symlink privilege is unavailable in this environment")
            raise

    def test_sqlite_database_and_private_evidence_round_trip(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "source-evidence"
            evidence.mkdir()
            (evidence / "case-1.json").write_text('{"event":"login"}', encoding="utf-8")
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY, title TEXT)")
                connection.execute("INSERT INTO incidents(title) VALUES (?)", ("Synthetic incident",))
                connection.execute("CREATE TABLE satark_evidence (id TEXT PRIMARY KEY, object_key TEXT)")
                connection.execute(
                    "INSERT INTO satark_evidence(id, object_key) VALUES (?, ?)",
                    ("evidence-1", str(evidence / "case-1.json")),
                )

            archive = root / "satark-backup.tar.gz"
            manifest = create_backup(archive, f"sqlite:///{database}", evidence)
            self.assertEqual(manifest["database_engine"], "sqlite")
            self.assertEqual(verify_backup(archive)["format"], "satark-backup-v1")

            restored_database = root / "restored.db"
            restored_evidence = root / "restored-evidence"
            restored_manifest = restore_backup(archive, f"sqlite:///{restored_database}", restored_evidence)
            self.assertEqual(restored_manifest["evidence_objects_rebased"], 1)
            with closing(sqlite3.connect(restored_database)) as connection, connection:
                row = connection.execute("SELECT title FROM incidents WHERE id = 1").fetchone()
            self.assertEqual(row[0], "Synthetic incident")
            with closing(sqlite3.connect(restored_database)) as connection, connection:
                restored_object_key = connection.execute(
                    "SELECT object_key FROM satark_evidence WHERE id = 'evidence-1'"
                ).fetchone()[0]
            self.assertEqual(restored_object_key, str(restored_evidence / "case-1.json"))
            self.assertTrue(Path(restored_object_key).is_file())
            self.assertEqual(
                (restored_evidence / "case-1.json").read_text(encoding="utf-8"),
                '{"event":"login"}',
            )
            if os.name != "nt":
                import stat
                self.assertEqual(stat.S_IMODE(archive.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(restored_database.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(restored_evidence.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE((restored_evidence / "case-1.json").stat().st_mode), 0o600)


    def test_backup_does_not_remove_another_process_temp_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "evidence"
            evidence.mkdir()
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("CREATE TABLE test (value TEXT)")
                connection.execute("INSERT INTO test(value) VALUES ('ok')")
            archive = root / "backup.tar.gz"
            temporary_archive = archive.with_name(archive.name + ".tmp")
            temporary_archive.write_bytes(b"owned by another backup process")
            with self.assertRaises(FileExistsError):
                create_backup(archive, f"sqlite:///{database}", evidence)
            self.assertEqual(
                temporary_archive.read_bytes(),
                b"owned by another backup process",
            )
            self.assertFalse(archive.exists())

    def test_firstlight_response_ledger_is_included_and_restored(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "source-evidence"
            evidence.mkdir()
            ledger = root / "response-ledger.sqlite3"
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY, title TEXT)")
                connection.execute("INSERT INTO incidents(title) VALUES ('lab incident')")
            with closing(sqlite3.connect(ledger)) as connection, connection:
                connection.execute("CREATE TABLE audit_events (sequence INTEGER PRIMARY KEY, event_type TEXT)")
                connection.execute("INSERT INTO audit_events(event_type) VALUES ('approval.requested')")

            archive = root / "complete-backup.tar.gz"
            with mock.patch.dict("os.environ", {"FIRSTLIGHT_RESPONSE_DB": str(ledger)}):
                manifest = create_backup(archive, f"sqlite:///{database}", evidence)
            self.assertIn("firstlight-response.sqlite3", manifest["files"])

            restored_database = root / "restored.db"
            restored_evidence = root / "restored-evidence"
            restored_ledger = root / "restored-response-ledger.sqlite3"
            restore_backup(archive, f"sqlite:///{restored_database}", restored_evidence, restored_ledger)
            with closing(sqlite3.connect(restored_ledger)) as connection, connection:
                row = connection.execute("SELECT event_type FROM audit_events WHERE sequence=1").fetchone()
            self.assertEqual(row[0], "approval.requested")
            self.assertFalse(restored_ledger.with_name(restored_ledger.name + ".satark-restore.tmp").exists())
            if os.name != "nt":
                import stat
                self.assertEqual(stat.S_IMODE(restored_ledger.stat().st_mode), 0o600)

    def test_restore_rejects_stale_sqlite_database_and_ledger_sidecars(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "evidence"
            evidence.mkdir()
            ledger = root / "ledger.sqlite3"
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY)")
            with closing(sqlite3.connect(ledger)) as connection, connection:
                connection.execute("CREATE TABLE response_events (id INTEGER PRIMARY KEY)")
            archive = root / "backup.tar.gz"
            with mock.patch.dict("os.environ", {"FIRSTLIGHT_RESPONSE_DB": str(ledger)}):
                create_backup(archive, f"sqlite:///{database}", evidence)

            restored_db = root / "restored.db"
            Path(str(restored_db) + "-wal").write_bytes(b"stale wal")
            with self.assertRaises(FileExistsError):
                restore_backup(
                    archive, f"sqlite:///{restored_db}", root / "restored-evidence",
                    root / "restored-ledger-a.sqlite3",
                )
            self.assertFalse(restored_db.exists())

            Path(str(restored_db) + "-wal").unlink()
            restored_ledger = root / "restored-ledger.sqlite3"
            Path(str(restored_ledger) + "-shm").write_bytes(b"stale shm")
            with self.assertRaises(FileExistsError):
                restore_backup(
                    archive, f"sqlite:///{restored_db}", root / "restored-evidence", restored_ledger
                )
            self.assertFalse(restored_db.exists())
            self.assertFalse(restored_ledger.exists())

    def test_backup_checksum_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "evidence"
            evidence.mkdir()
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("CREATE TABLE test (value TEXT)")
                connection.execute("INSERT INTO test(value) VALUES ('ok')")
            archive = root / "good.tar.gz"
            create_backup(archive, f"sqlite:///{database}", evidence)

            corrupted = root / "corrupted.tar.gz"
            with tarfile.open(archive, "r:gz") as source, tarfile.open(corrupted, "w:gz") as target:
                for member in source.getmembers():
                    raw = source.extractfile(member).read()
                    if member.name == "evidence.tar.gz":
                        raw += b"tampered"
                    info = tarfile.TarInfo(member.name)
                    info.size = len(raw)
                    target.addfile(info, io.BytesIO(raw))
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                verify_backup(corrupted)

    def test_postgres_backup_auth_uses_private_passfile_not_environment_or_arguments(self):
        import stat

        url = make_url("postgresql+psycopg://satark:private-secret@db.internal:5432/satark?sslmode=require")
        with mock.patch.dict(os.environ, {"PGPASSWORD": "ambient-secret"}):
            safe_url, env = _pg_env(url)
        self.assertTrue(safe_url.startswith("postgresql://"))
        self.assertNotIn("private-secret", safe_url)
        self.assertNotIn("PGPASSWORD", env)
        with _pg_auth_env(url) as auth_env:
            passfile = Path(auth_env["PGPASSFILE"])
            self.assertTrue(passfile.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(passfile.stat().st_mode), 0o600)
            self.assertIn("private-secret", passfile.read_text(encoding="utf-8"))
            self.assertNotIn("PGPASSWORD", auth_env)
        self.assertFalse(passfile.exists())



    def test_restore_refuses_symlink_targets_and_source_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "source-evidence"
            evidence.mkdir()
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("CREATE TABLE test (value TEXT)")
            archive = root / "backup.tar.gz"
            create_backup(archive, f"sqlite:///{database}", evidence)

            real_target = root / "real-evidence"
            real_target.mkdir()
            evidence_link = root / "evidence-link"
            self._symlink_or_skip(evidence_link, real_target, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                restore_backup(archive, f"sqlite:///{root / 'target.db'}", evidence_link)

            database_link = root / "database-link.db"
            self._symlink_or_skip(database_link, database)
            with self.assertRaisesRegex(FileNotFoundError, "unsafe"):
                create_backup(root / "linked-source-backup.tar.gz", f"sqlite:///{database_link}", evidence)

            evidence_source_link = root / "evidence-source-link"
            self._symlink_or_skip(evidence_source_link, evidence, target_is_directory=True)
            with closing(sqlite3.connect(root / "another.db")) as connection, connection:
                connection.execute("CREATE TABLE test (value TEXT)")
            with self.assertRaisesRegex(ValueError, "symbolic link"):
                create_backup(root / "linked-evidence-backup.tar.gz", f"sqlite:///{root / 'another.db'}", evidence_source_link)

    def test_restore_refuses_nonempty_evidence_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "source-evidence"
            evidence.mkdir()
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("CREATE TABLE test (value TEXT)")
            archive = root / "backup.tar.gz"
            create_backup(archive, f"sqlite:///{database}", evidence)
            target_database = root / "target.db"
            target_evidence = root / "target-evidence"
            target_evidence.mkdir()
            (target_evidence / "keep.txt").write_text("do not overwrite", encoding="utf-8")
            with self.assertRaisesRegex(FileExistsError, "must be empty"):
                restore_backup(archive, f"sqlite:///{target_database}", target_evidence)
            self.assertFalse(target_database.exists())


    def test_s3_evidence_is_exported_and_restored_without_original_bucket(self):
        import hashlib
        from evidence_store import get_object

        tenant = "11111111-1111-4111-8111-111111111111"
        case = "22222222-2222-4222-8222-222222222222"
        evidence_id = "33333333-3333-4333-8333-333333333333"
        payload = b"private S3 evidence bytes"
        digest = hashlib.sha256(payload).hexdigest()
        object_key = f"s3://satark-evidence/prod/{tenant}/{case}/{evidence_id}"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "evidence"
            evidence.mkdir()
            filesystem_id = "44444444-4444-4444-8444-444444444444"
            filesystem_payload = b"private filesystem evidence bytes"
            filesystem_digest = hashlib.sha256(filesystem_payload).hexdigest()
            filesystem_path = evidence / tenant / case / "filesystem.json"
            filesystem_path.parent.mkdir(parents=True)
            filesystem_path.write_bytes(filesystem_payload)
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute(
                    "CREATE TABLE satark_evidence (id TEXT PRIMARY KEY, tenant_id TEXT, case_id TEXT, object_key TEXT, source_sha256 TEXT)"
                )
                connection.executemany(
                    "INSERT INTO satark_evidence VALUES (?, ?, ?, ?, ?)",
                    [
                        (evidence_id, tenant, case, object_key, digest),
                        (filesystem_id, tenant, case, str(filesystem_path), filesystem_digest),
                    ],
                )
            with mock.patch.dict(os.environ, {
                "SATARK_S3_BUCKET": "satark-evidence",
                "SATARK_S3_PREFIX": "prod/",
            }), mock.patch("evidence_store.get_object", return_value=payload):
                archive = root / "mixed-backup.tar.gz"
                manifest = create_backup(archive, f"sqlite:///{database}", evidence)
            self.assertEqual(manifest["evidence_backend"], "mixed")
            self.assertEqual(manifest["evidence_objects_verified"], 2)
            self.assertEqual(verify_backup(archive)["evidence_backend"], "mixed")

            restored_database = root / "restored.db"
            restored_evidence = root / "restored-evidence"
            restore_backup(archive, f"sqlite:///{restored_database}", restored_evidence)
            with closing(sqlite3.connect(restored_database)) as connection, connection:
                restored_keys = dict(connection.execute(
                    "SELECT id, object_key FROM satark_evidence"
                ).fetchall())
            restored_s3_path = Path(restored_keys[evidence_id])
            restored_fs_path = Path(restored_keys[filesystem_id])
            self.assertTrue(restored_s3_path.is_file())
            self.assertEqual(restored_s3_path.read_bytes(), payload)
            self.assertEqual(restored_fs_path.read_bytes(), filesystem_payload)
            self.assertEqual(restored_keys[evidence_id], str(
                restored_evidence / "_satark_s3_export" / tenant / case / evidence_id
            ))
            self.assertEqual(restored_keys[filesystem_id], str(
                restored_evidence / tenant / case / "filesystem.json"
            ))

    def test_backup_refuses_missing_or_tampered_referenced_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "evidence"
            evidence.mkdir()
            object_path = evidence / "record.json"
            object_path.write_text('{"event":"original"}', encoding="utf-8")
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute(
                    "CREATE TABLE satark_evidence (id TEXT PRIMARY KEY, object_key TEXT, source_sha256 TEXT)"
                )
                connection.execute(
                    "INSERT INTO satark_evidence(id, object_key, source_sha256) VALUES (?, ?, ?)",
                    ("evidence-1", str(object_path), "0" * 64),
                )
            with self.assertRaisesRegex(ValueError, "SHA-256 verification"):
                create_backup(root / "tampered.tar.gz", f"sqlite:///{database}", evidence)
            self.assertFalse((root / "tampered.tar.gz").exists())

            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute("UPDATE satark_evidence SET object_key = ?", (str(evidence / "missing.json"),))
            with self.assertRaisesRegex(ValueError, "missing or outside"):
                create_backup(root / "missing.tar.gz", f"sqlite:///{database}", evidence)
            self.assertFalse((root / "missing.tar.gz").exists())


    def test_s3_backup_refuses_tampered_or_unavailable_remote_objects(self):
        import hashlib
        from evidence_store import EvidenceStoreError

        tenant = "11111111-1111-4111-8111-111111111111"
        case = "22222222-2222-4222-8222-222222222222"
        evidence_id = "33333333-3333-4333-8333-333333333333"
        original = b"expected private evidence"
        digest = hashlib.sha256(original).hexdigest()
        object_key = f"s3://satark-evidence/prod/{tenant}/{case}/{evidence_id}"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            database = root / "source.db"
            evidence = root / "evidence"
            evidence.mkdir()
            with closing(sqlite3.connect(database)) as connection, connection:
                connection.execute(
                    "CREATE TABLE satark_evidence (id TEXT PRIMARY KEY, tenant_id TEXT, case_id TEXT, object_key TEXT, source_sha256 TEXT)"
                )
                connection.execute(
                    "INSERT INTO satark_evidence VALUES (?, ?, ?, ?, ?)",
                    (evidence_id, tenant, case, object_key, digest),
                )
            env = {
                "SATARK_S3_BUCKET": "satark-evidence",
                "SATARK_S3_PREFIX": "prod/",
            }
            with mock.patch.dict(os.environ, env), mock.patch(
                "evidence_store.get_object", return_value=b"tampered evidence"
            ):
                with self.assertRaisesRegex(ValueError, "SHA-256 verification"):
                    create_backup(root / "tampered.tar.gz", f"sqlite:///{database}", evidence)
            with mock.patch.dict(os.environ, env), mock.patch(
                "evidence_store.get_object", side_effect=EvidenceStoreError("provider unavailable")
            ):
                with self.assertRaisesRegex(RuntimeError, "Unable to export an S3 evidence object"):
                    create_backup(root / "unavailable.tar.gz", f"sqlite:///{database}", evidence)
            self.assertFalse((root / "tampered.tar.gz").exists())
            self.assertFalse((root / "unavailable.tar.gz").exists())


    def test_archive_member_validation_rejects_posix_and_windows_traversal(self):
        for name in (
            "../escape", "..\\\\escape", "C:/Windows/system.ini",
            "C:\\\\Windows\\\\system.ini", "\\\\\\\\server\\\\share\\\\file",
            "/absolute/path", "folder/file:alternate-stream",
        ):
            self.assertFalse(_safe_member_name(name), name)
        self.assertTrue(_safe_member_name("tenant/case/evidence.json"))


if __name__ == "__main__":
    unittest.main()