from __future__ import annotations

import hashlib
import unittest

from firstlight_native_protocol import (
    NativeProtocolError, PROTOCOL_VERSION, create_signed_batch, sign_request,
    validate_batch, verify_request,
)


KEY = b"k" * 32
EVENT = {
    "schema": "satark.native-event.v1",
    "event_id": hashlib.sha256(b"auth-event").hexdigest(),
    "observed_at_unix": 1_800_000_000,
    "source": "/var/log/auth.log",
    "event_type": "auth_failed",
    "severity": "medium",
    "raw_sha256": hashlib.sha256(b"Failed password").hexdigest(),
    "raw_excerpt": "Failed password for invalid user test from 198.51.100.2",
    "collector": "satark-native-linux",
    "evidence_class": "observed_local_source",
}


class NativeProtocolTests(unittest.TestCase):
    def test_signed_batch_round_trips_and_verifies(self):
        body, headers = create_signed_batch(
            "host-01", [EVENT], KEY, timestamp=1_800_000_000,
            nonce="a" * 32,
        )
        verify_request(
            KEY, headers["X-FIRSTLIGHT-Timestamp"], headers["X-FIRSTLIGHT-Nonce"],
            body, headers["X-FIRSTLIGHT-Signature"], now=1_800_000_000,
        )
        self.assertEqual(validate_batch(__import__("json").loads(body))["agent_id"], "host-01")

    def test_body_tampering_fails_signature(self):
        body, headers = create_signed_batch(
            "host-01", [EVENT], KEY, timestamp=1_800_000_000,
            nonce="b" * 32,
        )
        with self.assertRaises(NativeProtocolError):
            verify_request(
                KEY, headers["X-FIRSTLIGHT-Timestamp"], headers["X-FIRSTLIGHT-Nonce"],
                body + b" ", headers["X-FIRSTLIGHT-Signature"], now=1_800_000_000,
            )

    def test_expired_request_is_rejected(self):
        body, headers = create_signed_batch(
            "host-01", [EVENT], KEY, timestamp=1_800_000_000,
            nonce="c" * 32,
        )
        with self.assertRaisesRegex(NativeProtocolError, "clock-skew"):
            verify_request(
                KEY, headers["X-FIRSTLIGHT-Timestamp"], headers["X-FIRSTLIGHT-Nonce"],
                body, headers["X-FIRSTLIGHT-Signature"], now=1_800_000_301,
            )

    def test_weak_key_and_duplicate_event_ids_are_rejected(self):
        with self.assertRaises(NativeProtocolError):
            sign_request(b"short", "1800000000", "d" * 32, b"{}")
        with self.assertRaises(NativeProtocolError):
            validate_batch({
                "protocol": PROTOCOL_VERSION, "agent_id": "host-01",
                "events": [EVENT, EVENT],
            })

    def test_unknown_event_type_and_extra_top_level_fields_are_rejected(self):
        event = dict(EVENT, event_type="arbitrary_command")
        with self.assertRaises(NativeProtocolError):
            validate_batch({"protocol": PROTOCOL_VERSION, "agent_id": "host-01", "events": [event]})
        with self.assertRaises(NativeProtocolError):
            validate_batch({
                "protocol": PROTOCOL_VERSION, "agent_id": "host-01",
                "events": [EVENT], "tenant_id": "attacker-selected",
            })

    def test_signature_from_another_key_is_rejected(self):
        body, headers = create_signed_batch(
            "host-01", [EVENT], KEY, timestamp=1_800_000_000,
            nonce="e" * 32,
        )
        with self.assertRaisesRegex(NativeProtocolError, "signature verification"):
            verify_request(
                b"x" * 32, headers["X-FIRSTLIGHT-Timestamp"], headers["X-FIRSTLIGHT-Nonce"],
                body, headers["X-FIRSTLIGHT-Signature"], now=1_800_000_000,
            )


if __name__ == "__main__":
    unittest.main()
