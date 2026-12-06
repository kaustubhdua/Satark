#!/usr/bin/env python3
"""Narrow root helper for FIRSTLIGHT's temporary Linux nftables IP block.

This helper accepts no shell fragments, arbitrary commands, rule expressions or
user-controlled timeouts. It supports one fixed action and a fixed five-minute
automatic expiry. Run only through the dedicated sudoers command grant.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import subprocess
import sys


TABLE = "satark_firstlight"
TTL_SECONDS = 300


def run_nft(script: str, *, allow_failure: bool = False) -> subprocess.CompletedProcess:
    result = subprocess.run(
        ["nft", "-f", "-"], input=script, text=True, capture_output=True, timeout=10,
        check=False,
    )
    if result.returncode and not allow_failure:
        raise RuntimeError("nftables rejected the fixed FIRSTLIGHT rule operation")
    return result


def ensure_block_set(family: str, set_name: str, address_type: str, expression: str) -> None:
    listed = subprocess.run(
        ["nft", "list", "set", "inet", TABLE, set_name],
        capture_output=True, text=True, timeout=5, check=False,
    )
    if listed.returncode:
        run_nft(
            f"add set inet {TABLE} {set_name} {{ type {address_type}; flags timeout; timeout {TTL_SECONDS}s; }}\n"
        )
    chain = subprocess.run(
        ["nft", "list", "chain", "inet", TABLE, "input"],
        capture_output=True, text=True, timeout=5, check=False,
    )
    if chain.returncode:
        run_nft(f"add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}\n")
        chain_text = ""
    else:
        chain_text = chain.stdout
    rule = f"{expression} @{set_name} drop"
    if rule not in chain_text:
        run_nft(f"add rule inet {TABLE} input {rule}\n")


def block_ip(value: str) -> dict:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("target must be a valid IP address") from None
    if not address.is_global:
        raise ValueError("only globally routable IP addresses can be blocked")
    if shutil.which("nft") is None:
        raise RuntimeError("nftables is not installed on this endpoint")
    table = subprocess.run(
        ["nft", "list", "table", "inet", TABLE],
        capture_output=True, text=True, timeout=5, check=False,
    )
    if table.returncode:
        run_nft(f"add table inet {TABLE}\n")
    if address.version == 4:
        set_name, address_type, expression = "blocked_ipv4", "ipv4_addr", "ip saddr"
    else:
        set_name, address_type, expression = "blocked_ipv6", "ipv6_addr", "ip6 saddr"
    ensure_block_set("inet", set_name, address_type, expression)
    literal = str(address)
    run_nft(f"delete element inet {TABLE} {set_name} {{ {literal} }}\n", allow_failure=True)
    run_nft(f"add element inet {TABLE} {set_name} {{ {literal} timeout {TTL_SECONDS}s }}\n")
    return {"status": "applied", "action": "block-ip", "address": literal, "ttl_seconds": TTL_SECONDS}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    block = sub.add_parser("block-ip")
    block.add_argument("--address", required=True, max_length=64)
    args = parser.parse_args(argv)
    if __import__("os").geteuid() != 0:
        print(json.dumps({"status": "failed", "detail": "root helper must run as root"}), file=sys.stderr)
        return 2
    try:
        result = block_ip(args.address)
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(json.dumps({"status": "unknown", "detail": str(exc)[:400]}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
