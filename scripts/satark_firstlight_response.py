#!/usr/bin/env python3
"""Narrow root helper for FIRSTLIGHT's temporary Linux nftables IP block.

This helper accepts no shell fragments, arbitrary commands, rule expressions or
user-controlled timeouts. It supports one fixed action and a fixed five-minute
automatic expiry. It must hold only CAP_NET_ADMIN, delegated by the dedicated
satark-firstlight-response systemd unit; there is no sudoers grant.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import stat
import shutil
import subprocess
import sys


TABLE = "satark_firstlight"
TTL_SECONDS = 300
PROTECTED_NETWORKS_FILE = "/etc/satark-firstlight/protected-networks.txt"
MAX_PROTECTED_NETWORKS_BYTES = 16 * 1024


def load_protected_networks(path: str = PROTECTED_NETWORKS_FILE) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError("root-owned protected network exclusions are missing or unsafe") from exc
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
                raise RuntimeError("protected network exclusions must be a root-owned private regular file")
            if info.st_size > MAX_PROTECTED_NETWORKS_BYTES:
                raise RuntimeError("protected network exclusions file is oversized")
            raw = handle.read(MAX_PROTECTED_NETWORKS_BYTES + 1)
    except OSError as exc:
        raise RuntimeError("protected network exclusions cannot be read safely") from exc
    if len(raw.encode("utf-8")) > MAX_PROTECTED_NETWORKS_BYTES:
        raise RuntimeError("protected network exclusions file is oversized")
    networks = []
    for line in raw.splitlines():
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise RuntimeError("protected network exclusions contain an invalid CIDR") from None
    if not networks:
        raise RuntimeError("at least one protected management/API/VPN network exclusion is required")
    return networks


def validate_block_target(value: str, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("target must be a valid IP address") from None
    if not address.is_global:
        raise ValueError("only globally routable IP addresses can be blocked")
    if any(address.version == network.version and address in network for network in networks):
        raise ValueError("target is within a protected management or infrastructure network")
    return address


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
    address = validate_block_target(value, load_protected_networks())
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


def has_net_admin_capability() -> bool:
    if os.geteuid() == 0:
        return True
    try:
        with open("/proc/self/status", "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("CapEff:"):
                    effective = int(line.split(":", 1)[1].strip(), 16)
                    return bool(effective & (1 << 12))  # CAP_NET_ADMIN
    except (OSError, ValueError):
        return False
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    block = sub.add_parser("block-ip")
    block.add_argument("--address", required=True)
    args = parser.parse_args(argv)
    if not has_net_admin_capability():
        print(json.dumps({"status": "failed", "detail": "response helper requires CAP_NET_ADMIN"}), file=sys.stderr)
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
