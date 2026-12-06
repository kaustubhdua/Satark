from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from firstlight_native_agent import pending_events, read_sensor_key, upload
from satark_native_sensor import append_hash_chain


def event(index: int):
    raw = f"auth-event-{index}".encode()
    return {
        "schema": "satark.native-event.v1",
        "event_id": hashlib.sha256(raw).hexdigest(),
        "observed_at_unix": 1_800_000_000 + index,
        "source": "/var/log/auth.log",
        "event_type": "auth_failed",
        "severity": "medium",
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_excerpt": f"Failed password test-{index}",
        "collector": "satark-native-linux",
        "evidence_class": "observed_local_source",
    }


class NativeAgentTests(unittest.TestCase):
    def test_upload_cursor_advances_only_over_acknowledged_hash(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "events.jsonl"
            checkpoint = root / "upload.json"
            append_hash_chain(journal, [event(1), event(2), event(3)])
            first, cursor, count = pending_events(journal, checkpoint, limit=2)
            self.assertEqual(count, 3)
            self.assertEqual(len(first), 2)
            checkpoint.write_text(json.dumps({"last_chain_hash": cursor}), encoding="utf-8")
            second, next_cursor, _ = pending_events(journal, checkpoint, limit=2)
            self.assertEqual(len(second), 1)
            self.assertNotEqual(cursor, next_cursor)

    def test_checkpoint_not_in_journal_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "events.jsonl"
            checkpoint = root / "upload.json"
            append_hash_chain(journal, [event(1)])
            checkpoint.write_text(json.dumps({"last_chain_hash": "f" * 64}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not present"):
                pending_events(journal, checkpoint)

    def test_tampered_journal_is_not_uploaded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = root / "events.jsonl"
            checkpoint = root / "upload.json"
            append_hash_chain(journal, [event(1)])
            journal.write_text(journal.read_text(encoding="utf-8").replace("auth_failed", "auth_success"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "hash chain"):
                pending_events(journal, checkpoint)

    def test_key_file_must_be_private_and_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sensor.key"
            path.write_text("ab" * 32, encoding="ascii")
            if os.name != "nt":
                path.chmod(0o600)
            self.assertEqual(read_sensor_key(path), bytes.fromhex("ab" * 32))
            if os.name != "nt":
                path.chmod(0o644)
                with self.assertRaisesRegex(ValueError, "group or other"):
                    read_sensor_key(path)

    def test_upload_rejects_plain_http_and_wrong_route(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            upload("http://localhost/api/firstlight/native-sensors/events", "host-01", b"k" * 32, [event(1)])
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            upload("https://example.org/api/other", "host-01", b"k" * 32, [event(1)])


if __name__ == "__main__":
    unittest.main()
