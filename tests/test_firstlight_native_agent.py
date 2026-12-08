from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import tempfile
import unittest
from pathlib import Path

from firstlight_native_agent import _execute_native_command, _response_endpoint, _signed_headers, pending_events, read_sensor_key, upload
from firstlight_native_protocol import verify_request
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

    def test_signed_response_command_request_binds_method_path_and_body(self):
        key = b"k" * 32
        path = b"GET\n/api/firstlight/native-sensors/commands/next"
        body = b""
        headers = _signed_headers("sensor-01", key, path, body)
        verify_request(
            key, headers["X-FIRSTLIGHT-Timestamp"], headers["X-FIRSTLIGHT-Nonce"],
            path + body, headers["X-FIRSTLIGHT-Signature"],
        )
        url, command_base = _response_endpoint("https://firstlight.example/api/firstlight/native-sensors/events")
        self.assertEqual(url, "https://firstlight.example/api/firstlight/native-sensors/commands/next")
        self.assertTrue(command_base.endswith("/commands/"))

    def test_native_response_agent_uses_only_fixed_root_helper(self):
        sensor_id = "44444444-4444-4444-8444-444444444444"
        command = {
            "command_id": "55555555-5555-4555-8555-555555555555",
            "approval_id": "66666666-6666-4666-8666-666666666666",
            "sensor_id": sensor_id, "action": "native.block_ip", "target": sensor_id,
            "payload": {"sensor_id": sensor_id, "ip_address": "8.8.8.8"},
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
        }
        replies = [
            {"status": "applied", "address": "8.8.8.8", "ttl_seconds": 300},
            {"status": "verified", "address": "8.8.8.8", "present": True},
        ]
        with patch("firstlight_native_agent._helper_request", side_effect=replies) as helper:
            result = _execute_native_command(command, sensor_id)
        self.assertEqual(result["status"], "applied")
        # The unprivileged agent only sends fixed-schema requests; it never execs a helper or sudo.
        self.assertEqual([c.args[0] for c in helper.call_args_list], [
            {"action": "block-ip", "address": "8.8.8.8"},
            {"action": "verify-block", "address": "8.8.8.8"},
        ])

    def test_response_is_unknown_not_applied_when_firewall_readback_disagrees(self):
        sensor_id = "44444444-4444-4444-8444-444444444444"
        command = {
            "command_id": "55555555-5555-4555-8555-555555555555",
            "approval_id": "66666666-6666-4666-8666-666666666666",
            "sensor_id": sensor_id, "action": "native.block_ip", "target": sensor_id,
            "payload": {"sensor_id": sensor_id, "ip_address": "8.8.8.8"},
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
        }
        replies = [{"status": "applied", "address": "8.8.8.8", "ttl_seconds": 300},
                   {"status": "verified", "address": "8.8.8.8", "present": False}]
        with patch("firstlight_native_agent._helper_request", side_effect=replies):
            self.assertEqual(_execute_native_command(command, sensor_id)["status"], "unknown")
        with patch("firstlight_native_agent._helper_request", side_effect=FileNotFoundError):
            self.assertEqual(_execute_native_command(command, sensor_id)["status"], "unknown")

    def test_native_response_agent_rejects_private_target_before_helper(self):
        sensor_id = "44444444-4444-4444-8444-444444444444"
        command = {
            "command_id": "55555555-5555-4555-8555-555555555555",
            "approval_id": "66666666-6666-4666-8666-666666666666",
            "sensor_id": sensor_id, "action": "native.block_ip", "target": sensor_id,
            "payload": {"sensor_id": sensor_id, "ip_address": "10.0.0.1"},
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=2)).isoformat(),
        }
        with patch("firstlight_native_agent._helper_request") as helper:
            result = _execute_native_command(command, sensor_id)
        self.assertEqual(result["status"], "failed")
        helper.assert_not_called()

    def test_upload_rejects_plain_http_and_wrong_route(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            upload("http://localhost/api/firstlight/native-sensors/events", "host-01", b"k" * 32, [event(1)])
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            upload("https://example.org/api/other", "host-01", b"k" * 32, [event(1)])


if __name__ == "__main__":
    unittest.main()
