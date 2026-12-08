#!/usr/bin/env python3
"""Narrow privileged helper for FIRSTLIGHT's temporary Linux nftables IP block.

Privilege boundary: the network-facing agent runs as the unprivileged
``satark-sensor`` user with no capabilities. This helper is the only component
that can change the firewall. It is started per connection by a systemd socket
unit (Accept=yes), runs as root with its capability bounding set reduced to
CAP_NET_ADMIN, and accepts one strict JSON request line over the socket from the
sensor user only (SO_PEERCRED is checked). It accepts no shell fragments,
arbitrary commands, rule expressions or caller-chosen timeouts. Supported
operations: ``block-ip`` (fixed five-minute expiry) and read-only
``verify-block``. Protected networks come from a root-owned 0600 policy file.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import stat
import pwd
import shutil
import socket
import struct
import subprocess
import sys


TABLE = "satark_firstlight"
TTL_SECONDS = 300
PROTECTED_NETWORKS_FILE = "/etc/satark-firstlight/protected-networks.txt"
CLIENT_USER = "satark-sensor"
MAX_REQUEST_BYTES = 512
MAX_PROTECTED_NETWORKS_BYTES = 16 * 1024


def load_protected_networks(path: str | None = None) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    path = PROTECTED_NETWORKS_FILE if path is None else path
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
    elif f"type {address_type}" not in listed.stdout or "timeout" not in listed.stdout:
        raise RuntimeError("existing FIRSTLIGHT nftables set has an unexpected definition; refusing to modify it")
    chain = subprocess.run(
        ["nft", "list", "chain", "inet", TABLE, "input"],
        capture_output=True, text=True, timeout=5, check=False,
    )
    if chain.returncode:
        run_nft(f"add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}\n")
        chain_text = ""
    else:
        chain_text = chain.stdout
        if "hook input" not in chain_text or "policy accept" not in chain_text:
            raise RuntimeError("existing FIRSTLIGHT nftables chain has an unexpected definition; refusing to modify it")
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
                    return bool(int(line.split(":", 1)[1].strip(), 16) & (1 << 12))  # CAP_NET_ADMIN
    except (OSError, ValueError):
        return False
    return False


def verify_block(value: str) -> dict:
    """Read-only: is the address currently in the FIRSTLIGHT block set, and for how long?"""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("target must be a valid IP address") from None
    set_name = "blocked_ipv4" if address.version == 4 else "blocked_ipv6"
    listed = subprocess.run(["nft", "-j", "list", "set", "inet", TABLE, set_name],
                            capture_output=True, text=True, timeout=5, check=False)
    if listed.returncode:
        return {"status": "verified", "action": "verify-block", "address": str(address), "present": False}
    try:
        elements = json.loads(listed.stdout)["nftables"]
    except (json.JSONDecodeError, KeyError, TypeError):
        raise RuntimeError("nftables returned unreadable set state") from None
    present, remaining = False, None
    for item in elements:
        for element in (item.get("set") or {}).get("elem", []) or []:
            entry = element.get("elem", element) if isinstance(element, dict) else {"val": element}
            if entry.get("val") == str(address):
                present, remaining = True, entry.get("expires")
    return {"status": "verified", "action": "verify-block", "address": str(address),
            "present": present, "expires_in_seconds": remaining}


def handle_request(raw: bytes, peer_uid: int, allowed_uid: int, *, block=None, verify=None) -> dict:
    """Validate one request line against the fixed schema and run the matching operation."""
    block = block or block_ip
    verify = verify or verify_block
    if peer_uid != allowed_uid:
        return {"status": "failed", "detail": "peer is not the FIRSTLIGHT sensor user"}
    if len(raw) > MAX_REQUEST_BYTES:
        return {"status": "failed", "detail": "request is oversized"}
    try:
        request = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"status": "failed", "detail": "request is not valid JSON"}
    if not isinstance(request, dict) or set(request) != {"action", "address"} or not isinstance(request["address"], str):
        return {"status": "failed", "detail": "request does not match the fixed schema"}
    try:
        if request["action"] == "block-ip":
            return block(request["address"])
        if request["action"] == "verify-block":
            return verify(request["address"])
    except ValueError as exc:
        return {"status": "failed", "detail": str(exc)[:200]}
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        return {"status": "unknown", "detail": str(exc)[:200]}
    return {"status": "failed", "detail": "unsupported action"}


def serve_connection(connection: socket.socket, allowed_uid: int, **handlers) -> dict:
    connection.settimeout(10)
    credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, peer_uid, _ = struct.unpack("3i", credentials)
    data = b""
    while b"\n" not in data and len(data) <= MAX_REQUEST_BYTES:
        chunk = connection.recv(256)
        if not chunk:
            break
        data += chunk
    result = handle_request(data.split(b"\n", 1)[0], peer_uid, allowed_uid, **handlers)
    connection.sendall(json.dumps(result, separators=(",", ":")).encode() + b"\n")
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("serve-stdio", help="serve one request on the systemd-provided connected socket (fd 0)")
    args = parser.parse_args(argv)
    if args.action == "serve-stdio":
        try:
            allowed_uid = pwd.getpwnam(CLIENT_USER).pw_uid
            connection = socket.socket(fileno=os.dup(0))
            serve_connection(connection, allowed_uid)
            return 0
        except (KeyError, OSError) as exc:
            print(json.dumps({"status": "failed", "detail": f"helper could not serve ({type(exc).__name__})"}), file=sys.stderr)
            return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
