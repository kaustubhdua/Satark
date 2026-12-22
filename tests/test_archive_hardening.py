"""Hostile-archive regressions for file_guard/archive.py: a tiny upload must not make the inspector parse millions of entries."""
import struct
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from file_guard.archive import inspect_zip_archive  # noqa: E402


def _zip_with_entries(count: int, zip64_style: bool = False) -> bytes:
    record = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + b"a"
    directory = record * count
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF if zip64_style else min(count, 0xFFFF),
                       0xFFFF if zip64_style else min(count, 0xFFFF), len(directory), 4, 0)
    return b"PK\x03\x04" + bytes(26) + directory + eocd


class ArchiveHardeningTests(unittest.TestCase):
    def test_central_directory_with_a_huge_entry_count_is_refused_quickly(self):
        data = _zip_with_entries(150_000, zip64_style=True)
        started = time.monotonic()
        result = inspect_zip_archive(data)
        self.assertLess(time.monotonic() - started, 1.0)
        self.assertIn(result["status"], {"limit_exceeded", "partial"})
        self.assertTrue(any(s["code"] == "ARCHIVE_ENTRY_COUNT_LIMIT" for s in result["signals"]))

    def test_ordinary_small_archive_is_still_inspected(self):
        import io
        import zipfile
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("a.txt", "hello")
        result = inspect_zip_archive(buffer.getvalue())
        self.assertNotEqual(result["status"], "limit_exceeded")
        self.assertEqual(result["entries_seen"], 1)


if __name__ == "__main__":
    unittest.main()
