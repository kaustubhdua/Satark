"""Exercise the real helper against the kernel's nftables (skipped when unavailable).

Run inside a throwaway network namespace so no host firewall state is touched:
    unshare -n python -m pytest tests/test_native_response_nft_live.py
"""
from __future__ import annotations

import json
import os
import subprocess

import pytest

import scripts.satark_firstlight_response as helper


def _nft_usable() -> bool:
    if os.geteuid() != 0:
        return False
    try:
        return subprocess.run(["nft", "list", "ruleset"], capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


pytestmark = pytest.mark.skipif(not _nft_usable(), reason="needs root and a usable nftables kernel interface")


@pytest.fixture()
def policy(tmp_path, monkeypatch):
    path = tmp_path / "protected.txt"
    path.write_text("10.0.0.0/8\n192.0.2.0/24\n2001:db8::/32\n")
    path.chmod(0o600)
    monkeypatch.setattr(helper, "PROTECTED_NETWORKS_FILE", str(path))
    subprocess.run(["nft", "flush", "ruleset"], check=True)
    yield path
    subprocess.run(["nft", "flush", "ruleset"], check=False)


def ruleset():
    return json.loads(subprocess.run(["nft", "-j", "list", "ruleset"], capture_output=True, text=True, check=True).stdout)


def test_block_is_applied_verified_and_expiring_ipv4_and_ipv6(policy):
    assert helper.block_ip("8.8.8.8")["status"] == "applied"
    assert helper.block_ip("2606:4700:4700::1111")["status"] == "applied"
    v4 = helper.verify_block("8.8.8.8")
    assert v4["present"] is True and 0 < v4["expires_in_seconds"] <= 300
    assert helper.verify_block("2606:4700:4700::1111")["present"] is True
    assert helper.verify_block("1.1.1.1")["present"] is False
    assert helper.block_ip("8.8.8.8")["status"] == "applied"  # idempotent; no duplicate rules
    rules = [i["rule"] for i in ruleset()["nftables"] if "rule" in i and i["rule"]["table"] == helper.TABLE]
    assert len(rules) == 2


def test_unrelated_firewall_state_is_left_untouched(policy):
    subprocess.run(["nft", "add", "table", "inet", "operator_table"], check=True)
    subprocess.run(["nft", "add", "chain", "inet", "operator_table", "keep",
                    "{ type filter hook input priority 0; policy drop; }"], check=True)
    before = [i for i in ruleset()["nftables"] if i.get("chain", {}).get("table") == "operator_table"]
    helper.block_ip("8.8.4.4")
    after = [i for i in ruleset()["nftables"] if i.get("chain", {}).get("table") == "operator_table"]
    assert before == after and before


def test_protected_and_non_global_targets_are_refused_without_touching_nft(policy):
    for target in ("10.1.2.3", "192.0.2.50", "127.0.0.1", "169.254.1.1", "2001:db8::5", "not-an-ip"):
        with pytest.raises(ValueError):
            helper.block_ip(target)
    assert not [i for i in ruleset()["nftables"] if i.get("table", {}).get("name") == helper.TABLE]


def test_unexpected_existing_state_is_not_modified(policy):
    subprocess.run(["nft", "add", "table", "inet", helper.TABLE], check=True)
    subprocess.run(["nft", "add", "chain", "inet", helper.TABLE, "input",
                    "{ type filter hook input priority -10; policy drop; }"], check=True)
    with pytest.raises(RuntimeError, match="unexpected definition"):
        helper.block_ip("8.8.8.8")


def test_missing_or_unsafe_policy_file_fails_closed(policy):
    policy.chmod(0o644)
    with pytest.raises(RuntimeError):
        helper.block_ip("8.8.8.8")
    policy.chmod(0o600)
    policy.write_text("# nothing configured\n")
    with pytest.raises(RuntimeError):
        helper.block_ip("8.8.8.8")
