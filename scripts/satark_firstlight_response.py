#!/usr/bin/env python3
"""Root-owned, narrowly scoped nftables executor for FIRSTLIGHT.

This process alone receives CAP_NET_ADMIN. The ordinary sensor agent connects
through a root-created UNIX socket. Requests are fixed-schema JSON; arbitrary
commands, nft expressions, shell fragments and caller-selected TTLs are rejected.
"""
from __future__ import annotations

import ipaddress
import json
import os
import pwd
import socket
import stat
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

SOCKET_PATH = "/run/satark-firstlight-response/control.sock"
STATE_DIR = Path("/var/lib/satark-firstlight-firewall")
RECEIPTS_PATH = STATE_DIR / "receipts.json"
PROTECTED_NETWORKS_FILE = "/etc/satark-firstlight/protected-networks.txt"
ENABLE_FILE = "/etc/satark-firstlight/response-enabled"
TABLE = "satark_firstlight"
TTL_SECONDS = 300
MAX_REQUEST_BYTES = 4096
MAX_STATE_BYTES = 1024 * 1024


class ResponsePolicyError(RuntimeError):
    pass


def _read_root_private(path: str, maximum: int) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ResponsePolicyError("root-owned response policy file is missing or unsafe") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o077:
            raise ResponsePolicyError("response policy files must be root-owned private regular files")
        if info.st_size > maximum:
            raise ResponsePolicyError("response policy file is oversized")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            raw = handle.read(maximum + 1)
    except OSError as exc:
        raise ResponsePolicyError("response policy file cannot be read safely") from exc
    if len(raw.encode("utf-8")) > maximum:
        raise ResponsePolicyError("response policy file is oversized")
    return raw


def response_is_enabled() -> bool:
    return _read_root_private(ENABLE_FILE, 64).strip() == "enabled"


def load_protected_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = _read_root_private(PROTECTED_NETWORKS_FILE, 16 * 1024)
    networks = []
    for line in raw.splitlines():
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        try:
            networks.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ResponsePolicyError("protected network exclusions contain an invalid CIDR") from None
    if not networks:
        raise ResponsePolicyError("at least one protected management/API/VPN network is required")
    return networks


def validate_request(value: Any) -> tuple[str, str]:
    if not isinstance(value, dict) or set(value) != {"action", "address", "ttl_seconds", "command_id"}:
        raise ResponsePolicyError("response request schema is invalid")
    if value.get("action") != "block_ip" or value.get("ttl_seconds") != TTL_SECONDS:
        raise ResponsePolicyError("only the fixed five-minute block_ip operation is supported")
    command_id = value.get("command_id")
    try:
        if not isinstance(command_id, str) or str(uuid.UUID(command_id)) != command_id.lower():
            raise ValueError
    except (ValueError, AttributeError):
        raise ResponsePolicyError("response command ID is invalid") from None
    raw = value.get("address")
    if not isinstance(raw, str) or len(raw) > 64:
        raise ResponsePolicyError("target must be a valid IP address")
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        raise ResponsePolicyError("target must be a valid IP address") from None
    if not address.is_global:
        raise ResponsePolicyError("only globally routable IP addresses can be blocked")
    if any(address.version == network.version and address in network for network in load_protected_networks()):
        raise ResponsePolicyError("target is within a protected management or infrastructure network")
    return str(address), str(uuid.UUID(command_id))


def atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory_info = os.stat(path.parent, follow_symlinks=False)
    if not stat.S_ISDIR(directory_info.st_mode) or directory_info.st_uid != 0 or stat.S_IMODE(directory_info.st_mode) & 0o077:
        raise ResponsePolicyError("privileged response state directory must be root-owned and mode 0700")
    fd, temporary = tempfile.mkstemp(prefix=".response-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def load_receipts() -> dict[str, Any]:
    if not RECEIPTS_PATH.exists():
        return {}
    raw = _read_root_private(str(RECEIPTS_PATH), MAX_STATE_BYTES)
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        raise ResponsePolicyError("privileged response receipt ledger is corrupt; manual recovery is required") from None
    if not isinstance(value, dict) or not isinstance(value.get("receipts"), dict):
        raise ResponsePolicyError("privileged response receipt ledger is malformed")
    return value["receipts"]


def _run_nft(arguments: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            ["nft", *arguments], input=input_text, capture_output=True, text=True,
            timeout=10, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ResponsePolicyError(f"nftables operation could not be confirmed ({type(exc).__name__})") from None
    if result.returncode:
        raise ResponsePolicyError("nftables rejected the fixed FIRSTLIGHT firewall operation")
    return result


def _objects(table_json: dict) -> list[dict]:
    rows = table_json.get("nftables")
    if not isinstance(rows, list):
        raise ResponsePolicyError("nftables returned an invalid table description")
    return [row for row in rows if isinstance(row, dict) and "metainfo" not in row]


def _rule_set_name(rule: dict) -> str | None:
    if rule.get("family") != "inet" or rule.get("table") != TABLE or rule.get("chain") != "input":
        return None
    expr = rule.get("expr")
    if not isinstance(expr, list) or len(expr) != 2 or "drop" not in expr[1]:
        return None
    match = expr[0].get("match") if isinstance(expr[0], dict) else None
    if not isinstance(match, dict) or match.get("op") != "==":
        return None
    left = match.get("left", {})
    right = match.get("right", {})
    payload = left.get("payload", {}) if isinstance(left, dict) else {}
    set_name = right.get("set") if isinstance(right, dict) else None
    if payload == {"protocol": "ip", "field": "saddr"} and set_name == "@blocked_ipv4":
        return "blocked_ipv4"
    if payload == {"protocol": "ip6", "field": "saddr"} and set_name == "@blocked_ipv6":
        return "blocked_ipv6"
    return None


def ensure_firewall_layout() -> None:
    if os.geteuid() != 0:
        raise ResponsePolicyError("privileged firewall executor must run as root")
    table_result = subprocess.run(
        ["nft", "-j", "list", "table", "inet", TABLE],
        capture_output=True, text=True, timeout=5, check=False,
    )
    if table_result.returncode:
        if "No such file or directory" not in table_result.stderr:
            raise ResponsePolicyError("existing nftables state could not be inspected safely")
        _run_nft(["-f", "-"], input_text=(
            f"add table inet {TABLE}\n"
            f"add set inet {TABLE} blocked_ipv4 {{ type ipv4_addr; flags timeout; timeout {TTL_SECONDS}s; }}\n"
            f"add set inet {TABLE} blocked_ipv6 {{ type ipv6_addr; flags timeout; timeout {TTL_SECONDS}s; }}\n"
            f"add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}\n"
            f"add rule inet {TABLE} input ip saddr @blocked_ipv4 drop\n"
            f"add rule inet {TABLE} input ip6 saddr @blocked_ipv6 drop\n"
        ))
        return
    try:
        parsed = json.loads(table_result.stdout)
    except json.JSONDecodeError:
        raise ResponsePolicyError("existing nftables table is not valid JSON; refusing to modify it") from None
    objects = _objects(parsed)
    tables = [x["table"] for x in objects if "table" in x]
    if len(tables) != 1 or tables[0].get("family") != "inet" or tables[0].get("name") != TABLE:
        raise ResponsePolicyError("dedicated FIRSTLIGHT nftables table identity is unexpected")
    chains = [x["chain"] for x in objects if "chain" in x]
    sets = [x["set"] for x in objects if "set" in x]
    rules = [x["rule"] for x in objects if "rule" in x]
    elements = [x["element"] for x in objects if "element" in x]
    unknown = [x for x in objects if not any(k in x for k in ("table", "chain", "set", "rule", "element"))]
    if unknown or len(chains) > 1 or len(sets) > 2 or len(rules) > 2:
        raise ResponsePolicyError("dedicated FIRSTLIGHT nftables table contains unexpected objects")
    if chains and (chains[0].get("name") != "input" or chains[0].get("type") != "filter"
                   or chains[0].get("hook") != "input" or chains[0].get("policy") != "accept"
                   or chains[0].get("prio") not in (-10, "filter - 10")):
        raise ResponsePolicyError("dedicated FIRSTLIGHT nftables chain has unexpected policy or hook")
    expected_sets = {"blocked_ipv4": "ipv4_addr", "blocked_ipv6": "ipv6_addr"}
    for item in sets:
        name = item.get("name")
        timeout = item.get("timeout", TTL_SECONDS * 1000)
        if (name not in expected_sets or item.get("type") != expected_sets[name]
                or "timeout" not in item.get("flags", [])
                or not isinstance(timeout, (int, float)) or timeout > TTL_SECONDS * 1000):
            raise ResponsePolicyError("dedicated FIRSTLIGHT nftables set has unexpected type or flags")
    for item in elements:
        name = item.get("name")
        if item.get("family") != "inet" or item.get("table") != TABLE or name not in expected_sets:
            raise ResponsePolicyError("dedicated FIRSTLIGHT nftables element belongs to an unexpected set")
        entries = item.get("elem", [])
        if not isinstance(entries, list):
            entries = [entries]
        for entry in entries:
            value = entry.get("val") if isinstance(entry, dict) else entry
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                raise ResponsePolicyError("dedicated FIRSTLIGHT nftables set contains an invalid address") from None
            timeout = entry.get("timeout") if isinstance(entry, dict) else None
            if ((name == "blocked_ipv4" and address.version != 4)
                    or (name == "blocked_ipv6" and address.version != 6)
                    or not address.is_global
                    or (timeout is not None and (not isinstance(timeout, (int, float))
                                                  or timeout <= 0 or timeout > TTL_SECONDS * 1000 + 5000))):
                raise ResponsePolicyError("dedicated FIRSTLIGHT nftables set contains an out-of-policy address or expiry")
    found_rules = [_rule_set_name(rule) for rule in rules]
    if any(name is None for name in found_rules) or len(set(found_rules)) != len(found_rules):
        raise ResponsePolicyError("dedicated FIRSTLIGHT nftables chain contains an unexpected or duplicate rule")
    additions = []
    if not chains:
        additions.append(f"add chain inet {TABLE} input {{ type filter hook input priority -10; policy accept; }}")
    present_sets = {item.get("name") for item in sets}
    for name, kind in expected_sets.items():
        if name not in present_sets:
            additions.append(f"add set inet {TABLE} {name} {{ type {kind}; flags timeout; timeout {TTL_SECONDS}s; }}")
    for name, expression in (("blocked_ipv4", "ip saddr"), ("blocked_ipv6", "ip6 saddr")):
        if name not in found_rules:
            additions.append(f"add rule inet {TABLE} input {expression} @{name} drop")
    if additions:
        _run_nft(["-f", "-"], input_text="\n".join(additions) + "\n")


def _set_contains(address: str, set_name: str) -> bool:
    result = _run_nft(["-j", "list", "set", "inet", TABLE, set_name])
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return False
    rows = payload.get("nftables", [])
    for row in rows:
        element = row.get("element", {}) if isinstance(row, dict) else {}
        entries = element.get("elem", []) if isinstance(element, dict) else []
        for item in entries if isinstance(entries, list) else []:
            if isinstance(item, dict) and item.get("val") == address:
                timeout = item.get("timeout")
                return isinstance(timeout, (int, float)) and 0 < timeout <= TTL_SECONDS * 1000 + 5000
    return False


def execute_block(address: str, command_id: str) -> dict:
    ensure_firewall_layout()
    if address.count(":"):
        set_name, family = "blocked_ipv6", "inet"
        delete_command = f"delete element {family} {TABLE} {set_name} {{ {address} }}"
        add_command = f"add element {family} {TABLE} {set_name} {{ {address} timeout {TTL_SECONDS}s }}"
    else:
        set_name, family = "blocked_ipv4", "inet"
        delete_command = f"delete element {family} {TABLE} {set_name} {{ {address} }}"
        add_command = f"add element {family} {TABLE} {set_name} {{ {address} timeout {TTL_SECONDS}s }}"
    subprocess.run(["nft", "-f", "-"], input=delete_command + "\n", capture_output=True, text=True, timeout=10, check=False)
    _run_nft(["-f", "-"], input_text=add_command + "\n")
    if not _set_contains(address, set_name):
        raise ResponsePolicyError("nftables did not independently verify the expected temporary block")
    return {"status": "applied", "command_id": command_id, "address": address, "ttl_seconds": TTL_SECONDS}


def _peer_uid(connection: socket.socket) -> int:
    import struct
    raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", raw)
    return uid


def handle_request(payload: dict, *, peer_uid: int, expected_uid: int) -> dict:
    if peer_uid != expected_uid:
        raise ResponsePolicyError("local response IPC peer is not the sensor service account")
    if not response_is_enabled():
        raise ResponsePolicyError("endpoint native response is locally disabled")
    address, command_id = validate_request(payload)
    receipts = load_receipts()
    if command_id in receipts:
        prior = receipts[command_id]
        if isinstance(prior, dict) and prior.get("status") == "applied" and isinstance(prior.get("result"), dict):
            return prior["result"]
        return {"status": "unknown", "command_id": command_id, "detail": "Previous helper execution is unresolved; automatic re-execution is forbidden."}
    if len(receipts) >= 5000:
        applied = [key for key, value in receipts.items() if isinstance(value, dict) and value.get("status") == "applied"]
        for old_id in applied[:max(0, len(receipts) - 4999)]:
            receipts.pop(old_id, None)
        if len(receipts) >= 5000:
            raise ResponsePolicyError("privileged receipt ledger is full of unresolved actions; manual reconciliation is required")
    receipts[command_id] = {"status": "started", "address": address, "started_at": int(time.time())}
    atomic_write_json(RECEIPTS_PATH, {"receipts": receipts})
    try:
        result = execute_block(address, command_id)
    except (OSError, ResponsePolicyError, subprocess.SubprocessError) as exc:
        receipts[command_id] = {"status": "unknown", "address": address, "detail": str(exc)[:300]}
        atomic_write_json(RECEIPTS_PATH, {"receipts": receipts})
        return {"status": "unknown", "command_id": command_id, "detail": "Firewall action could not be independently verified; inspect endpoint state manually."}
    receipts[command_id] = {"status": "applied", "address": address, "result": result}
    if len(receipts) > 5000:
        applied = [key for key, value in receipts.items() if isinstance(value, dict) and value.get("status") == "applied"]
        for old_id in applied[:len(receipts) - 5000]:
            receipts.pop(old_id, None)
    atomic_write_json(RECEIPTS_PATH, {"receipts": receipts})
    return result


def serve(socket_path: str = SOCKET_PATH) -> None:
    sensor_uid = pwd.getpwnam("satark-sensor").pw_uid
    path = Path(socket_path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    os.chmod(path, 0o660)
    server.listen(8)
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(5)
            try:
                raw = b""
                while b"\n" not in raw and len(raw) <= MAX_REQUEST_BYTES:
                    chunk = connection.recv(min(1024, MAX_REQUEST_BYTES + 1 - len(raw)))
                    if not chunk:
                        break
                    raw += chunk
                if len(raw) > MAX_REQUEST_BYTES or b"\n" not in raw:
                    raise ResponsePolicyError("local response IPC request is oversized or incomplete")
                payload = json.loads(raw.split(b"\n", 1)[0].decode("utf-8"))
                result = handle_request(payload, peer_uid=_peer_uid(connection), expected_uid=sensor_uid)
                response = {"status": result.get("status", "unknown"), **result}
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError, ResponsePolicyError, OSError) as exc:
                response = {"status": "failed", "detail": str(exc)[:300]}
            try:
                connection.sendall(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")
            except OSError:
                pass


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", default=SOCKET_PATH)
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    if not args.serve:
        parser.error("the privileged helper runs only as a local IPC daemon")
    serve(args.socket)
