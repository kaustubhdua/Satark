from io import BytesIO, StringIO
from contextlib import closing
import hashlib
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from file_guard.agents import fuse_evidence, route_file
from file_guard.engine import scan_bytes, scan_stream, scan_path, scan_directory
from file_guard.history import ScanHistory
from file_guard.intelligence import ThreatIntelligenceStore

class FileGuardTests(unittest.TestCase):
    def test_pdf_fingerprint_without_content_extraction(self):
        result = scan_bytes(b"%PDF-1.7\nprivate text", "note.pdf")
        self.assertEqual(result.detected_type, "PDF")
        self.assertFalse(result.content_extracted)
        self.assertFalse(result.executed)

    def test_specialist_agent_trace_is_structured(self):
        result = scan_bytes(b"%PDF-1.7 sample", "sample.pdf")
        self.assertEqual(result.agent_trace[0]["agent"], "file_router")
        self.assertIn("sha256_intelligence", result.agent_trace[0]["specialists"])
        self.assertEqual(result.agent_trace[-1]["agent"], "evidence_fusion")
        self.assertFalse(result.content_extracted)

    def test_router_adds_yara_only_when_configured(self):
        plain = route_file("file.pdf", "PDF", yara_configured=False)
        with_yara = route_file("file.pdf", "PDF", yara_configured=True)
        self.assertNotIn("local_yara", plain["specialists"])
        self.assertIn("local_yara", with_yara["specialists"])

    def test_yara_eicar_fixture_matches_and_benign_fixture_does_not(self):
        try:
            import yara  # noqa: F401
        except ImportError:
            self.skipTest("Optional yara-python dependency is not installed")
        from file_guard.agents import inspect_yara
        rule_path = Path(__file__).parent / "fixtures" / "yara" / "satark_eicar_test.yar"
        eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        matched = inspect_yara(eicar, rule_path)
        benign = inspect_yara(b"ordinary harmless sample bytes", rule_path)
        self.assertTrue(matched["available"])
        self.assertEqual(matched["matches"], ["SATARK_EICAR_TEST_ONLY"])
        self.assertEqual(benign["matches"], [])
        self.assertEqual(benign["status"], "no_match")

    def test_benign_hash_never_downgrades_suspicious_metadata(self):
        result = fuse_evidence(
            [{"code": "EXTENSION_SIGNATURE_MISMATCH", "severity": "high"}],
            {"label": "benign"}, []
        )
        self.assertEqual(result["verdict"], "Suspicious")

    def test_additional_static_file_signatures(self):
        cases = [
            (b"BM" + bytes(32), "photo.bmp", "BMP image"),
            (b"II*\x00" + bytes(32), "photo.tiff", "TIFF image"),
            (b"RIFF" + bytes(4) + b"WAVE" + bytes(16), "audio.wav", "WAV audio"),
            (bytes(4) + b"ftypisom" + bytes(16), "clip.mp4", "ISO base media / MP4"),
            (b"SQLite format 3\x00" + bytes(16), "cache.sqlite3", "SQLite database"),
            (b"\x1f\x8b" + bytes(16), "archive.gz", "GZIP archive"),
        ]
        for payload, filename, expected in cases:
            with self.subTest(filename=filename):
                result = scan_bytes(payload, filename)
                self.assertEqual(result.detected_type, expected)
                self.assertFalse(result.content_extracted)
                self.assertFalse(result.executed)

    def test_signature_extension_mismatch(self):
        result = scan_bytes(b"MZ" + bytes(32), "invoice.pdf")
        self.assertEqual(result.verdict, "Suspicious")
        self.assertIn("EXTENSION_SIGNATURE_MISMATCH", [x["code"] for x in result.signals])

    def test_double_extension(self):
        result = scan_bytes(b"MZ" + bytes(32), "invoice.pdf.exe")
        self.assertIn("DOUBLE_EXTENSION", [x["code"] for x in result.signals])
        self.assertEqual(result.verdict, "Suspicious")

    def test_exact_historical_hash_match(self):
        payload = b"%PDF-1.7 test"
        digest = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            store = ThreatIntelligenceStore(Path(tmp) / "intel.sqlite3")
            imported = store.import_csv(StringIO(f"sha256,label,family\n{digest},malicious,test\n"), "test-snapshot")
            self.assertEqual(imported["inserted"], 1)
            self.assertEqual(scan_bytes(payload, "test.pdf", intelligence=store).verdict, "Known threat")

    def test_existing_hash_database_migrates_file_type_column(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "old.sqlite3"
            with closing(sqlite3.connect(path)) as db:
                with db:
                    db.execute("""CREATE TABLE hashes (
                        sha256 TEXT PRIMARY KEY,
                        label TEXT NOT NULL CHECK(label IN ('malicious','benign')),
                        family TEXT NOT NULL DEFAULT '',
                        source TEXT NOT NULL,
                        dataset_date TEXT NOT NULL DEFAULT ''
                    )""")
            store = ThreatIntelligenceStore(path)
            with closing(sqlite3.connect(path)) as db:
                with db:
                    columns = {row[1] for row in db.execute("PRAGMA table_info(hashes)")}
            self.assertIn("file_type", columns)
            self.assertEqual(store.stats()["total"], 0)

    def test_clear_intelligence_removes_indicators(self):
        digest = hashlib.sha256(b"fixture").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "intel.sqlite3"
            store = ThreatIntelligenceStore(database)
            store.import_csv(StringIO(f"sha256,label\n{digest},malicious\n"), "snapshot")
            store.clear()
            self.assertEqual(store.stats()["total"], 0)
            # SQLite context managers commit but do not close their handles.
            # Explicitly verify the store releases the file for Windows cleanup.
            database.unlink()

    def test_historical_import_retains_file_type_provenance(self):
        digest = hashlib.sha256(b"apk-fixture").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            store = ThreatIntelligenceStore(Path(tmp) / "intel.sqlite3")
            store.import_csv(
                StringIO(f"sha256,label,file_type,dataset_date\n{digest},1,APK,2024-12-01\n"),
                "EMBER2024-APK-train",
            )
            result = scan_bytes(b"apk-fixture", "sample.apk", intelligence=store)
            self.assertEqual(result.verdict, "Known threat")
            self.assertEqual(result.intelligence_match["file_type"], "APK")
            self.assertEqual(result.intelligence_match["dataset_date"], "2024-12-01")

    def test_intelligence_stats_report_file_type_and_source_coverage(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ThreatIntelligenceStore(Path(tmp) / "intel.sqlite3")
            store.import_csv(StringIO(
                "sha256,label,file_type\n" + "a" * 64 + ",malicious,APK\n" +
                "b" * 64 + ",benign,PDF\n"
            ), "EMBER2024-test")
            stats = store.stats()
            self.assertEqual(stats["by_file_type"], {"APK": 1, "PDF": 1})
            self.assertEqual(stats["source_count"], 1)

    def test_conflicting_labels_rejected(self):
        digest = hashlib.sha256(b"x").hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            store = ThreatIntelligenceStore(Path(tmp) / "intel.sqlite3")
            store.import_csv(StringIO(f"sha256,label\n{digest},benign\n"), "snapshot-a")
            with self.assertRaises(ValueError):
                store.import_csv(StringIO(f"sha256,label\n{digest},malicious\n"), "snapshot-b")

    def test_builtin_byte_patterns_run_in_direct_and_chunked_stream_scans(self):
        class ChunkedReader:
            def __init__(self, payload, chunk_size=7):
                self.stream = BytesIO(payload)
                self.chunk_size = chunk_size

            def read(self, requested=-1):
                return self.stream.read(self.chunk_size if requested < 0 else min(requested, self.chunk_size))

        pdf = b"%PDF-1.7\n" + (b"A" * 8192) + b"/OpenAction /JavaScript"
        direct = scan_bytes(pdf, "sample.pdf")
        streamed = scan_stream(ChunkedReader(pdf), "sample.pdf")
        for result in (direct, streamed):
            codes = [signal["code"] for signal in result.signals]
            self.assertIn("BUILTIN_PATTERN_MATCH", codes)
            builtin = next(item for item in result.agent_trace if item["agent"] == "builtin_byte_signatures")
            self.assertIn("PDF_OPENACTION_JAVASCRIPT", [item["rule_id"] for item in builtin["matches"]])
        self.assertEqual(direct.sha256, streamed.sha256)
        self.assertEqual(direct.verdict, streamed.verdict)

        script = b"downloadstring" + (b" " * 512) + b"Invoke-Expression"
        script_result = scan_stream(ChunkedReader(script, chunk_size=5), "payload.ps1")
        builtin = next(item for item in script_result.agent_trace if item["agent"] == "builtin_byte_signatures")
        self.assertIn("SCRIPT_DOWNLOAD_EXECUTE", [item["rule_id"] for item in builtin["matches"]])

    def test_ole_macro_tokens_match_when_separated_across_chunks(self):
        from file_guard.engine import scan_stream
        payload = (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" +
                   b"A" * 512 + b"AutoOpen" + b"B" * 512 + b"Shell")
        class SmallChunks:
            def __init__(self, value):
                self.stream = BytesIO(value)
            def read(self, requested=-1):
                return self.stream.read(11 if requested < 0 else min(requested, 11))
        result = scan_stream(SmallChunks(payload), "macro.doc")
        builtin = next(item for item in result.agent_trace if item["agent"] == "builtin_byte_signatures")
        self.assertIn("OLE_AUTOOPEN_SHELL", [item["rule_id"] for item in builtin["matches"]])

    def test_javascript_markers_are_accumulated_across_stream_chunks(self):
        from file_guard.engine import scan_stream
        payload = b"eval(" + b"A" * 200 + b"fromCharCode" + b"B" * 200 + b"unescape("
        class SmallChunks:
            def __init__(self, value):
                self.stream = BytesIO(value)
            def read(self, requested=-1):
                return self.stream.read(9 if requested < 0 else min(requested, 9))
        result = scan_stream(SmallChunks(payload), "payload.js")
        builtin = next(item for item in result.agent_trace if item["agent"] == "builtin_byte_signatures")
        self.assertIn("JAVASCRIPT_OBFUSCATION_CLUSTER", [item["rule_id"] for item in builtin["matches"]])

    def test_incremental_builtin_matcher_retains_only_bounded_overlap(self):
        from file_guard.agents import BuiltinSignatureMatcher
        matcher = BuiltinSignatureMatcher("sample.pdf", "PDF")
        for _ in range(1000):
            matcher.update(b"ordinary-data-" * 1024)
        self.assertLessEqual(len(matcher._raw_tail), matcher._RAW_TAIL_BYTES)
        self.assertLessEqual(len(matcher._compact_tail), matcher._COMPACT_TAIL_BYTES)
        self.assertEqual(matcher.result()["status"], "no_match")

    def test_stream_size_limit(self):
        with self.assertRaises(ValueError):
            scan_stream(BytesIO(b"12345"), "x.bin", max_bytes=4)

    def test_stream_scan_matches_byte_scan_and_preserves_display_name(self):
        payload = b"%PDF-1.7 streamed fixture"
        streamed = scan_stream(BytesIO(payload), "report.pdf")
        direct = scan_bytes(payload, "report.pdf")
        self.assertEqual(streamed.sha256, direct.sha256)
        self.assertEqual(streamed.detected_type, direct.detected_type)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "opaque-cache-name.tmp"
            path.write_bytes(payload)
            result = scan_path(path, filename="original-report.pdf")
            self.assertEqual(result.filename, "original-report.pdf")
            self.assertEqual(result.sha256, direct.sha256)

    def test_directory_scan_and_symlink_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "one.pdf").write_bytes(b"%PDF-1.7")
            try:
                (root / "link.pdf").symlink_to(root / "one.pdf")
            except OSError as error:
                if getattr(error, "winerror", None) == 1314:
                    self.skipTest("Windows symlink privilege is not available")
                raise
            result = scan_directory(root)
            self.assertEqual(result["files_scanned"], 1)
            self.assertEqual(result["results"][0]["filename"], "one.pdf")

    def test_directory_depth_limit_is_reported_as_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nested = root / "level-one" / "level-two"
            nested.mkdir(parents=True)
            (nested / "hidden.pdf").write_bytes(b"%PDF-1.7 fixture")

            result = scan_directory(root, max_depth=1)

            self.assertEqual(result["files_scanned"], 0)
            self.assertTrue(result["limit_reached"])
            self.assertIn(
                {"path": str(root / "level-one" / "level-two"), "error": "DIRECTORY_DEPTH_LIMIT"},
                result["errors"],
            )
            self.assertFalse(result["results"])

    def test_scan_path_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real.bin"
            target.write_bytes(b"test")
            link = root / "link.bin"
            try:
                link.symlink_to(target)
            except OSError as error:
                if getattr(error, "winerror", None) == 1314:
                    self.skipTest("Windows symlink privilege is not available")
                raise
            with self.assertRaises(OSError):
                scan_path(link)

    def test_history_is_bounded_and_contains_metadata_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            history = ScanHistory(Path(tmp) / "history.sqlite3", max_records=2)
            for i in range(3):
                history.add(scan_bytes(f"file-{i}".encode(), f"{i}.bin"))
            records = history.list_recent(10)
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0]["filename"], "2.bin")
            self.assertNotIn("content", records[0])
            self.assertEqual(records[0]["report"]["file"]["filename"], "2.bin")
            self.assertTrue(records[0]["report"]["report_sha256"])

    def test_history_search_and_verdict_filters_are_bounded_and_literal(self):
        with tempfile.TemporaryDirectory() as tmp:
            history = ScanHistory(Path(tmp) / "history.sqlite3")
            history.add(scan_bytes(b"%PDF-1.7 fixture", "Quarterly_Report.pdf"))
            history.add(scan_bytes(b"MZ" + bytes(80), "suspicious.pdf"))

            self.assertEqual([row["filename"] for row in history.list_recent(search="QUARTERLY")],
                             ["Quarterly_Report.pdf"])
            self.assertEqual([row["filename"] for row in history.list_recent(search="Windows executable")],
                             ["suspicious.pdf"])
            self.assertEqual([row["filename"] for row in history.list_recent(verdict="Suspicious")],
                             ["suspicious.pdf"])
            self.assertEqual(history.list_recent(search="%"), [], "SQL wildcard characters must be literal")
            self.assertEqual([row["filename"] for row in history.list_recent(search="_")],
                             ["Quarterly_Report.pdf"], "underscore matches only a literal underscore")
            self.assertEqual(history.list_recent(search="a" * 300), [])
            with self.assertRaises(ValueError):
                history.list_recent(verdict="Known safe")


    def test_zip_archive_members_are_inspected_without_extracting_or_executing(self):
        payload = BytesIO()
        with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("docs/readme.txt", "ordinary documentation")
            archive.writestr("bin/installer.exe", b"MZ" + bytes(128))
            archive.writestr("../escape.ps1", "Write-Output 'not executed'")
        result = scan_bytes(payload.getvalue(), "bundle.zip")
        self.assertEqual(result.archive_report["status"], "partial")
        self.assertEqual(result.archive_report["entries_seen"], 3)
        codes = {signal["code"] for signal in result.signals}
        self.assertIn("ARCHIVE_EXECUTABLE_MEMBER", codes)
        self.assertIn("ARCHIVE_PATH_TRAVERSAL", codes)
        self.assertFalse(result.executed)
        self.assertFalse(result.content_extracted)
        self.assertEqual(result.archive_report["entries_inspected"], 3)
        self.assertEqual(result.verdict, "Suspicious")

    def test_zip_archive_stream_and_direct_scan_have_matching_findings(self):
        payload = BytesIO()
        with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("readme.txt", "safe sample")
            archive.writestr("tools/run.sh", "#!/bin/sh\necho sample")
        raw = payload.getvalue()

        class TinyReader:
            def __init__(self, content):
                self.stream = BytesIO(content)

            def read(self, requested=-1):
                return self.stream.read(min(requested, 11) if requested >= 0 else 11)

        direct = scan_bytes(raw, "sample.zip")
        streamed = scan_stream(TinyReader(raw), "sample.zip")
        self.assertEqual(direct.archive_report, streamed.archive_report)
        self.assertEqual(direct.sha256, streamed.sha256)
        self.assertIn("ARCHIVE_EXECUTABLE_MEMBER", {x["code"] for x in streamed.signals})

    def test_zip_archive_detects_case_and_unicode_equivalent_member_names(self):
        payload = BytesIO()
        with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("Reports/Quarterly.txt", "first")
            archive.writestr("reports/quarterly.TXT", "second")
            archive.writestr("cafe\u0301.txt", "third")
            archive.writestr("caf\u00e9.txt", "fourth")

        result = scan_bytes(payload.getvalue(), "collisions.zip")
        duplicate_findings = [
            item for item in result.archive_report["findings"]
            if item["rule_id"] == "ARCHIVE_DUPLICATE_MEMBER"
        ]
        self.assertEqual(len(duplicate_findings), 2)
        self.assertEqual(result.archive_report["status"], "partial")
        self.assertEqual(result.verdict, "Needs review")

    def test_invalid_zip_is_reported_as_incomplete_not_safe(self):
        result = scan_bytes(b"PK\x03\x04truncated", "broken.zip")
        self.assertEqual(result.archive_report["status"], "invalid")
        self.assertIn("ARCHIVE_PARSE_FAILED", {x["code"] for x in result.signals})
        self.assertEqual(result.verdict, "Needs review")


    def test_archive_anomalies_influence_the_final_verdict(self):
        path_traversal = fuse_evidence(
            [{"code": "ARCHIVE_PATH_TRAVERSAL", "severity": "high"}]
        )
        self.assertEqual(path_traversal["verdict"], "Suspicious")
        self.assertEqual(path_traversal["precedence"], "archive_anomaly")

        incomplete = fuse_evidence(
            [{"code": "ARCHIVE_INSPECTION_SIZE_LIMIT", "severity": "medium"}]
        )
        self.assertEqual(incomplete["verdict"], "Needs review")


    def test_archive_members_run_builtin_static_content_checks(self):
        payload = BytesIO()
        pdf = b"%PDF-1.7\n" + (b"ABCDEFGH" * 64) + b"/OpenAction /JavaScript"
        script = (b"downloadstring" + (b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" * 8)
                  + b"Invoke-Expression")
        with zipfile.ZipFile(payload, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("docs/attachment.pdf", pdf)
            archive.writestr("scripts/installer.ps1", script)

        result = scan_bytes(payload.getvalue(), "attachments.zip")
        matches = {signal.get("rule_id") for signal in result.signals
                   if signal["code"] == "BUILTIN_PATTERN_MATCH"}
        self.assertIn("PDF_OPENACTION_JAVASCRIPT", matches)
        self.assertIn("SCRIPT_DOWNLOAD_EXECUTE", matches)
        self.assertEqual(result.verdict, "Suspicious")

if __name__ == "__main__":
    unittest.main()
