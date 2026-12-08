from __future__ import annotations

import ipaddress
import os
import stat
import tempfile
from types import SimpleNamespace
from unittest.mock import patch
import unittest
from pathlib import Path

from scripts.satark_firstlight_response import has_net_admin_capability, load_protected_networks, validate_block_target


class NativeResponseSafetyTests(unittest.TestCase):
    def test_net_admin_capability_is_required_for_non_root_helper(self):
        with patch("scripts.satark_firstlight_response.os.geteuid", return_value=1000), patch(
            "builtins.open", return_value=__import__("io").StringIO("Name:\ttest\nCapEff:\t0000000000001000\n")
        ):
            self.assertTrue(has_net_admin_capability())
        with patch("scripts.satark_firstlight_response.os.geteuid", return_value=1000), patch(
            "builtins.open", return_value=__import__("io").StringIO("Name:\ttest\nCapEff:\t0000000000000000\n")
        ):
            self.assertFalse(has_net_admin_capability())

    def test_public_target_outside_protected_ranges_is_accepted(self):
        networks = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("192.168.0.0/16")]
        self.assertEqual(str(validate_block_target("8.8.8.8", networks)), "8.8.8.8")
        self.assertEqual(str(validate_block_target("2606:4700:4700::1111", networks)), "2606:4700:4700::1111")

    def test_protected_ranges_are_rejected_on_endpoint(self):
        networks = [
            ipaddress.ip_network("8.8.8.0/24"),
            ipaddress.ip_network("2606:4700:4700::/48"),
        ]
        for address in ("8.8.8.8", "2606:4700:4700::1111"):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "protected"):
                validate_block_target(address, networks)

    def test_non_global_targets_are_rejected_even_if_not_listed(self):
        networks = [ipaddress.ip_network("10.0.0.0/8")]
        for address in ("10.1.2.3", "127.0.0.1", "169.254.1.1", "192.0.2.10", "::1"):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "globally routable"):
                validate_block_target(address, networks)

    def test_empty_or_missing_protected_network_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "protected-networks.txt"
            with self.assertRaisesRegex(RuntimeError, "missing or unsafe"):
                load_protected_networks(str(path))
            path.write_text("# no networks configured\n", encoding="utf-8")
            os.chmod(path, 0o600)
            fake_stat = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_size=path.stat().st_size)
            with patch("scripts.satark_firstlight_response.os.fstat", return_value=fake_stat):
                with self.assertRaisesRegex(RuntimeError, "at least one"):
                    load_protected_networks(str(path))

    def test_invalid_protected_network_entry_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "protected-networks.txt"
            path.write_text("not-a-cidr\n", encoding="utf-8")
            os.chmod(path, 0o600)
            fake_stat = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=0, st_size=path.stat().st_size)
            with patch("scripts.satark_firstlight_response.os.fstat", return_value=fake_stat):
                with self.assertRaisesRegex(RuntimeError, "invalid CIDR"):
                    load_protected_networks(str(path))


if __name__ == "__main__":
    unittest.main()


import json as _json
import os as _os
import socket as _socket
import threading as _threading

import pytest as _pytest

from scripts.satark_firstlight_response import handle_request, serve_connection

_ME = _os.getuid()


def _fake(applied=None):
    calls = []

    def block(address):
        validate_block_target(address, [__import__("ipaddress").ip_network("10.0.0.0/8")])  # same validator as the real helper
        calls.append(("block", address))
        return {"status": "applied", "action": "block-ip", "address": address, "ttl_seconds": 300}

    def verify(address):
        calls.append(("verify", address))
        return {"status": "verified", "address": address, "present": True}

    return calls, {"block": block, "verify": verify}


@_pytest.mark.parametrize("raw", [
    b"not json", b"[]", b'{"action":"block-ip"}', b'{"action":"block-ip","address":"8.8.8.8","ttl":9999}',
    b'{"action":"block-ip","address":8}', b'{"action":"run","address":"8.8.8.8"}',
    b'{"action":"block-ip","address":"8.8.8.8; nft flush ruleset"}', b"x" * 600,
])
def test_helper_rejects_anything_outside_the_fixed_schema(raw):
    calls, handlers = _fake()
    result = handle_request(raw, _ME, _ME, **handlers)
    assert result["status"] in {"failed", "unknown"}
    assert calls == []


def test_helper_rejects_wrong_peer_and_accepts_exact_schema():
    calls, handlers = _fake()
    assert handle_request(b'{"action":"block-ip","address":"8.8.8.8"}', _ME + 1, _ME, **handlers)["status"] == "failed"
    assert calls == []
    assert handle_request(b'{"action":"block-ip","address":"8.8.8.8"}', _ME, _ME, **handlers)["status"] == "applied"
    assert handle_request(b'{"action":"verify-block","address":"8.8.8.8"}', _ME, _ME, **handlers)["present"] is True


def test_helper_serves_a_real_unix_socket_with_peer_credentials():
    calls, handlers = _fake()
    server, client = _socket.socketpair()
    thread = _threading.Thread(target=serve_connection, args=(server, _ME), kwargs=handlers)
    thread.start()
    client.sendall(b'{"action":"block-ip","address":"8.8.8.8"}\n')
    reply = _json.loads(client.makefile().readline())
    thread.join(5)
    assert reply["status"] == "applied" and calls == [("block", "8.8.8.8")]
    # A peer with a different uid is refused before any firewall operation.
    server, client = _socket.socketpair()
    thread = _threading.Thread(target=serve_connection, args=(server, _ME + 1), kwargs=handlers)
    thread.start()
    client.sendall(b'{"action":"block-ip","address":"1.1.1.1"}\n')
    assert _json.loads(client.makefile().readline())["status"] == "failed"
    thread.join(5)
    assert ("block", "1.1.1.1") not in calls
