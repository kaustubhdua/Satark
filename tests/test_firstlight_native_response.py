from __future__ import annotations

import ipaddress
import json
import subprocess
import unittest
import uuid
from unittest.mock import patch

from scripts import satark_firstlight_response as helper
from integrations.native_response import available_response_actions
from cryptography.fernet import Fernet


class NativeResponseSafetyTests(unittest.TestCase):
    def setUp(self):
        self.networks = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("192.168.0.0/16")]
        self.enabled = patch.object(helper, "response_is_enabled", return_value=True)
        self.protected = patch.object(helper, "load_protected_networks", return_value=self.networks)
        self.enabled.start()
        self.protected.start()
        self.addCleanup(self.enabled.stop)
        self.addCleanup(self.protected.stop)

    def request(self, **overrides):
        payload = {
            "action": "block_ip",
            "address": "8.8.8.8",
            "ttl_seconds": 300,
            "command_id": str(uuid.uuid4()),
        }
        payload.update(overrides)
        return payload

    def test_fixed_schema_and_public_target_are_accepted(self):
        address, command_id = helper.validate_request(self.request())
        self.assertEqual(address, "8.8.8.8")
        self.assertEqual(len(command_id), 36)

    def test_arbitrary_action_arguments_and_ttl_are_rejected(self):
        with self.assertRaisesRegex(helper.ResponsePolicyError, "schema"):
            helper.validate_request(self.request(shell="id"))
        with self.assertRaisesRegex(helper.ResponsePolicyError, "fixed five-minute"):
            helper.validate_request(self.request(ttl_seconds=900))

    def test_non_global_and_protected_targets_are_rejected(self):
        for address in ("127.0.0.1", "10.1.2.3", "192.0.2.10", "169.254.1.1"):
            with self.subTest(address=address), self.assertRaises(helper.ResponsePolicyError):
                helper.validate_request(self.request(address=address))
        self.networks.append(ipaddress.ip_network("8.8.8.0/24"))
        with self.assertRaisesRegex(helper.ResponsePolicyError, "protected"):
            helper.validate_request(self.request())

    def test_command_id_must_be_a_canonical_uuid(self):
        with self.assertRaisesRegex(helper.ResponsePolicyError, "command ID"):
            helper.validate_request(self.request(command_id="../../etc/passwd"))

    def test_untrusted_local_peer_is_rejected(self):
        with self.assertRaisesRegex(helper.ResponsePolicyError, "peer"):
            helper.handle_request(self.request(), peer_uid=1001, expected_uid=1000)

    def test_local_disabled_file_fails_closed(self):
        with patch.object(helper, "response_is_enabled", return_value=False):
            with self.assertRaisesRegex(helper.ResponsePolicyError, "locally disabled"):
                helper.handle_request(self.request(), peer_uid=1000, expected_uid=1000)

    def test_duplicate_command_id_is_at_most_once(self):
        receipts = {}
        result = {"status": "applied", "command_id": self.request()["command_id"],
                  "address": "8.8.8.8", "ttl_seconds": 300}
        with patch.object(helper, "load_receipts", side_effect=lambda: dict(receipts)), \
             patch.object(helper, "atomic_write_json", side_effect=lambda _path, data: receipts.update(data["receipts"])), \
             patch.object(helper, "execute_block", return_value=result) as execute:
            request = self.request(command_id=result["command_id"])
            first = helper.handle_request(request, peer_uid=1000, expected_uid=1000)
            second = helper.handle_request(request, peer_uid=1000, expected_uid=1000)
        self.assertEqual(first, result)
        self.assertEqual(second, result)
        execute.assert_called_once_with("8.8.8.8", result["command_id"])

    def test_interrupted_started_command_is_never_reexecuted(self):
        command_id = str(uuid.uuid4())
        receipts = {command_id: {"status": "started", "address": "8.8.8.8"}}
        with patch.object(helper, "load_receipts", return_value=receipts), \
             patch.object(helper, "execute_block") as execute:
            result = helper.handle_request(self.request(command_id=command_id), peer_uid=1000, expected_uid=1000)
        self.assertEqual(result["status"], "unknown")
        execute.assert_not_called()

    def test_unresolved_receipt_ledger_fails_closed_when_full(self):
        receipts = {str(uuid.uuid4()): {"status": "started"} for _ in range(5000)}
        with patch.object(helper, "load_receipts", return_value=receipts), \
             patch.object(helper, "atomic_write_json"), \
             patch.object(helper, "execute_block") as execute:
            with self.assertRaisesRegex(helper.ResponsePolicyError, "full of unresolved"):
                helper.handle_request(self.request(), peer_uid=1000, expected_uid=1000)
        execute.assert_not_called()

    def test_native_response_accepts_active_key_from_rotation_keyring(self):
        active = Fernet.generate_key().decode("ascii")
        with patch.dict("os.environ", {
            "SATARK_ENABLE_LIVE_RESPONSE": "true",
            "FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS": "10.0.0.0/8",
            "FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS": active,
        }, clear=False):
            self.assertEqual(available_response_actions(), ["native.block_ip"])

    def test_native_response_fails_closed_for_invalid_active_key(self):
        with patch.dict("os.environ", {
            "SATARK_ENABLE_LIVE_RESPONSE": "true",
            "FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS": "10.0.0.0/8",
            "FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS": "not-a-fernet-key",
        }, clear=False):
            self.assertEqual(available_response_actions(), [])

    def test_existing_unexpected_nftables_chain_is_never_modified(self):
        output = json.dumps({"nftables": [
            {"table": {"family": "inet", "name": helper.TABLE}},
            {"chain": {"family": "inet", "table": helper.TABLE, "name": "input",
                       "type": "filter", "hook": "input", "prio": -10, "policy": "drop"}},
        ]})
        completed = subprocess.CompletedProcess(args=["nft"], returncode=0, stdout=output, stderr="")
        with patch.object(helper.os, "geteuid", return_value=0), patch.object(helper.subprocess, "run", return_value=completed) as run:
            with self.assertRaisesRegex(helper.ResponsePolicyError, "unexpected policy"):
                helper.ensure_firewall_layout()
        run.assert_called_once()

if __name__ == "__main__":
    unittest.main()
