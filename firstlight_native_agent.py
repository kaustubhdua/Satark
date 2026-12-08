#!/usr/bin/env python3
"""Upload a verified SATARK native sensor journal to FIRSTLIGHT over HTTPS.

The collector and uploader are separate: collection can continue offline, and
the upload cursor advances only after the server acknowledges a durable batch.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import secrets
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
import ssl

from firstlight_native_protocol import MAX_BATCH_EVENTS, MAX_BODY_BYTES, PROTOCOL_VERSION, canonical_json, create_signed_batch, sign_request, verify_request
from satark_native_sensor import _open_regular_nofollow, compact_journal, load_json, read_journal_state, write_json_atomic

RESPONSE_SOCKET = "/run/satark-firstlight/response.sock"
COMPACT_THRESHOLD_BYTES = 4 * 1024 * 1024  # acknowledged records are dropped once the journal exceeds this

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_sensor_key(path: Path) -> bytes:
    fd = _open_regular_nofollow(path)
    try:
        info = os.fstat(fd)
        if os.name != "nt" and stat.S_IMODE(info.st_mode) & 0o077:
            raise ValueError("sensor key file must not be accessible by group or other users")
        with os.fdopen(fd, "rb") as handle:
            raw = handle.read(513)
    except OSError as exc:
        raise ValueError("sensor key file cannot be read safely") from exc
    if len(raw) > 512:
        raise ValueError("sensor key file is oversized")
    try:
        key = bytes.fromhex(raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError):
        raise ValueError("sensor key file must contain a hexadecimal key") from None
    if not 32 <= len(key) <= 64:
        raise ValueError("sensor key must decode to 32–64 random bytes")
    return key


def pending_events(journal: Path, checkpoint: Path, limit: int = MAX_BATCH_EVENTS, agent_id: str = "sensor"):
    valid, count, anchor, _ = read_journal_state(journal)
    if not valid:
        raise ValueError("sensor journal hash chain is invalid")
    state = load_json(checkpoint)
    cursor = state.get("last_chain_hash", "0" * 64)
    if not isinstance(cursor, str) or len(cursor) != 64:
        raise ValueError("upload checkpoint is malformed")
    events = []
    last_hash = cursor
    cursor_seen = cursor == "0" * 64 or cursor == anchor
    fd = _open_regular_nofollow(journal)
    with os.fdopen(fd, "rb") as handle:
        for raw in handle:
            try:
                item = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise ValueError("sensor journal contains malformed JSON") from None
            if item.get("schema") == "satark.journal-anchor.v1":
                continue
            chain_hash = item.get("chain_hash")
            if not cursor_seen:
                if chain_hash == cursor:
                    cursor_seen = True
                continue
            if chain_hash == cursor:
                continue
            if len(events) >= limit:
                break
            candidate = events + [item]
            encoded = canonical_json({"protocol": PROTOCOL_VERSION, "agent_id": agent_id, "events": candidate})
            if len(encoded) > MAX_BODY_BYTES:
                if not events:
                    raise ValueError("one journal event exceeds the native sensor request size limit")
                break
            events.append(item)
            last_hash = chain_hash
    if not cursor_seen:
        raise ValueError("upload checkpoint is not present in the current journal; refusing to skip events")
    return events, last_hash, count


def upload(url: str, agent_id: str, key: bytes, events: list[dict], timeout: int = 15) -> dict:
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment
            or not parsed.path.rstrip("/").endswith("/api/firstlight/native-sensors/events")):
        raise ValueError("endpoint must be the HTTPS FIRSTLIGHT native sensor events URL without credentials or query")
    body, headers = create_signed_batch(agent_id, events, key)
    headers["Accept"] = "application/json"
    request = Request(url, data=body, headers=headers, method="POST")
    opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(64 * 1024 + 1)
            if len(raw) > 64 * 1024:
                raise ValueError("server response exceeded 64 KiB")
            if response.status != 202:
                raise ValueError("server did not acknowledge the event batch")
    except HTTPError as exc:
        raise ValueError(f"server rejected the batch with HTTP {exc.code}") from None
    except (URLError, TimeoutError, OSError) as exc:
        raise ValueError(f"FIRSTLIGHT endpoint is unreachable ({type(exc).__name__})") from None
    try:
        result = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("server returned an invalid acknowledgement") from None
    if not isinstance(result, dict) or result.get("status") != "accepted" or result.get("received") != len(events):
        raise ValueError("server acknowledgement did not match the submitted batch")
    return result


def _response_endpoint(events_url: str) -> tuple[str, str]:
    parsed = urlsplit(events_url)
    expected_path = "/api/firstlight/native-sensors/events"
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("native response requires the configured HTTPS FIRSTLIGHT endpoint")
    if parsed.query or parsed.fragment or parsed.path.rstrip("/") != expected_path:
        raise ValueError("endpoint must be the HTTPS FIRSTLIGHT native sensor events URL")
    base = f"https://{parsed.netloc}"
    return (
        base + "/api/firstlight/native-sensors/commands/next",
        base + "/api/firstlight/native-sensors/commands/",
    )


def _signed_headers(agent_id: str, key: bytes, path_material: bytes, body: bytes) -> dict[str, str]:
    timestamp = f"{int(time.time()):010d}"
    nonce = secrets.token_hex(16)
    signature = sign_request(key, timestamp, nonce, path_material + body)
    return {
        "X-FIRSTLIGHT-Agent": agent_id,
        "X-FIRSTLIGHT-Timestamp": timestamp,
        "X-FIRSTLIGHT-Nonce": nonce,
        "X-FIRSTLIGHT-Signature": signature,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }


def _read_signed_response(response, key: bytes, max_bytes: int = 64 * 1024) -> dict:
    raw = response.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError("FIRSTLIGHT signed response exceeded its size limit")
    try:
        verify_request(
            key,
            response.headers.get("X-FIRSTLIGHT-Response-Timestamp", ""),
            response.headers.get("X-FIRSTLIGHT-Response-Nonce", ""),
            raw,
            response.headers.get("X-FIRSTLIGHT-Response-Signature", ""),
        )
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("FIRSTLIGHT response signature or JSON payload is invalid") from None
    if not isinstance(payload, dict):
        raise ValueError("FIRSTLIGHT response must be a JSON object")
    return payload


def _post_command_result(result_url: str, agent_id: str, key: bytes,
                         command_id: str, result: dict) -> dict:
    body = canonical_json(result)
    path = f"POST\n/api/firstlight/native-sensors/commands/{command_id}/result\n".encode()
    headers = _signed_headers(agent_id, key, path, body)
    request = Request(result_url, data=body, headers=headers, method="POST")
    opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request, timeout=20) as response:
            if response.status != 200:
                raise ValueError("FIRSTLIGHT did not acknowledge the native response result")
            payload = _read_signed_response(response, key)
    except HTTPError as exc:
        raise ValueError(f"FIRSTLIGHT rejected the native response result (HTTP {exc.code})") from None
    except (URLError, TimeoutError, OSError) as exc:
        raise ValueError(f"FIRSTLIGHT result endpoint is unreachable ({type(exc).__name__})") from None
    if payload.get("status") != "recorded" or payload.get("command_id") != command_id:
        raise ValueError("FIRSTLIGHT result acknowledgement does not match the command")
    return payload


def _execute_native_command(command: dict, agent_id: str) -> dict:
    if set(command) != {"command_id", "approval_id", "sensor_id", "action", "target", "payload", "expires_at"}:
        return {"status": "failed", "detail": "Command schema is invalid; no action was executed."}
    if command.get("sensor_id") != agent_id or command.get("target") != agent_id:
        return {"status": "failed", "detail": "Command target does not match this enrolled sensor."}
    if command.get("action") != "native.block_ip":
        return {"status": "failed", "detail": "Command action is not supported by this native agent."}
    payload = command.get("payload")
    if not isinstance(payload, dict) or set(payload) != {"sensor_id", "ip_address"} or payload.get("sensor_id") != agent_id:
        return {"status": "failed", "detail": "Command payload is invalid; no action was executed."}
    try:
        address = ipaddress.ip_address(payload.get("ip_address", ""))
    except ValueError:
        return {"status": "failed", "detail": "Command IP address is invalid; no action was executed."}
    if not address.is_global:
        return {"status": "failed", "detail": "Only globally routable addresses are supported."}
    try:
        expiry = __import__("datetime").datetime.fromisoformat(command["expires_at"].replace("Z", "+00:00"))
        if expiry.tzinfo is None or expiry.timestamp() <= time.time():
            return {"status": "failed", "detail": "Command expired before execution; no action was executed."}
    except (KeyError, TypeError, ValueError):
        return {"status": "failed", "detail": "Command expiry is invalid; no action was executed."}
    request = {"action": "block-ip", "address": str(address)}
    try:
        result = _helper_request(request)
    except (OSError, ValueError) as exc:
        return {"status": "unknown", "detail": f"Response helper could not be confirmed ({type(exc).__name__}); inspect endpoint firewall state before retrying."}
    if result.get("status") != "applied" or result.get("address") != str(address):
        return {"status": "unknown", "detail": "Response helper result did not match the approved target; inspect endpoint firewall state."}
    try:
        check = _helper_request({"action": "verify-block", "address": str(address)})
    except (OSError, ValueError):
        return {"status": "unknown", "detail": "Block was applied but could not be independently verified; inspect endpoint firewall state."}
    if check.get("status") != "verified" or check.get("present") is not True:
        return {"status": "unknown", "detail": "Block was reported applied but the endpoint firewall does not list it."}
    return {"status": "applied", "detail": f"Temporary nftables block for {address} applied and read back from the endpoint firewall (expires in {result.get('ttl_seconds')} seconds)."}


def _helper_request(request: dict, socket_path: str = RESPONSE_SOCKET, timeout: float = 30.0) -> dict:
    """One request/one reply over the root-owned helper socket; the agent holds no capabilities."""
    import socket as _socket
    payload = json.dumps(request, separators=(",", ":")).encode() + b"\n"
    with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        connection.connect(socket_path)
        connection.sendall(payload)
        data = b""
        while b"\n" not in data and len(data) < 4096:
            chunk = connection.recv(1024)
            if not chunk:
                break
            data += chunk
    try:
        result = json.loads(data.split(b"\n", 1)[0])
    except json.JSONDecodeError:
        raise ValueError("helper reply is not JSON") from None
    if not isinstance(result, dict):
        raise ValueError("helper reply is not an object")
    return result


def respond_once(url: str, agent_id: str, key: bytes, receipt_file: Path) -> dict:
    """Retry unacknowledged receipts, then claim and execute at most one command."""
    commands_url, command_base = _response_endpoint(url)
    state = load_json(receipt_file)
    receipts = state.get("receipts", {})
    if not isinstance(receipts, dict):
        raise ValueError("native response receipt state is malformed")
    opener = build_opener(NoRedirect(), HTTPSHandler(context=ssl.create_default_context()))

    for command_id, receipt in list(receipts.items()):
        if not isinstance(receipt, dict):
            continue
        if receipt.get("acknowledged") is True:
            continue
        result = receipt.get("result")
        if receipt.get("status") == "started":
            result = {"status": "unknown", "detail": "Previous response attempt was interrupted; automatic re-execution is forbidden."}
            receipts[command_id] = {"status": "unknown", "result": result, "acknowledged": False}
            write_json_atomic(receipt_file, {"receipts": receipts})
        if isinstance(result, dict):
            _post_command_result(command_base + command_id + "/result", agent_id, key, command_id, result)
            receipts[command_id]["acknowledged"] = True
            write_json_atomic(receipt_file, {"receipts": receipts})

    path = b"GET\n/api/firstlight/native-sensors/commands/next"
    headers = _signed_headers(agent_id, key, path, b"")
    request = Request(commands_url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=20) as response:
            if response.status != 200:
                raise ValueError("FIRSTLIGHT command endpoint returned an unexpected status")
            payload = _read_signed_response(response, key)
    except HTTPError as exc:
        raise ValueError(f"FIRSTLIGHT command endpoint rejected the sensor (HTTP {exc.code})") from None
    except (URLError, TimeoutError, OSError) as exc:
        raise ValueError(f"FIRSTLIGHT command endpoint is unreachable ({type(exc).__name__})") from None
    if payload.get("status") != "ok":
        raise ValueError("FIRSTLIGHT command response is invalid")
    command = payload.get("command")
    if command is None:
        return {"status": "idle", "pending_receipts": len([x for x in receipts.values() if isinstance(x, dict) and not x.get("acknowledged")])}
    if not isinstance(command, dict):
        raise ValueError("FIRSTLIGHT command payload is invalid")
    command_id = command.get("command_id")
    if not isinstance(command_id, str) or not re.fullmatch(r"[0-9a-f-]{36}", command_id, re.I):
        raise ValueError("FIRSTLIGHT command ID is invalid")
    if command_id in receipts:
        # The server should never redeliver a claimed command; never execute twice.
        return {"status": "duplicate_delivery_ignored", "command_id": command_id}
    receipts[command_id] = {"status": "started", "acknowledged": False}
    write_json_atomic(receipt_file, {"receipts": receipts})
    result = _execute_native_command(command, agent_id)
    receipts[command_id] = {"status": result["status"], "result": result, "acknowledged": False}
    if len(receipts) > 5000:
        acknowledged = [key for key, value in receipts.items() if isinstance(value, dict) and value.get("acknowledged")]
        for old_id in acknowledged[:len(receipts) - 5000]:
            receipts.pop(old_id, None)
    write_json_atomic(receipt_file, {"receipts": receipts})
    _post_command_result(command_base + command_id + "/result", agent_id, key, command_id, result)
    receipts[command_id]["acknowledged"] = True
    write_json_atomic(receipt_file, {"receipts": receipts})
    return {"status": result["status"], "command_id": command_id, "detail": result["detail"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    upload_parser = sub.add_parser("upload", help="upload verified local telemetry journal")
    upload_parser.add_argument("--url", required=True, help="HTTPS URL ending in /api/firstlight/native-sensors/events")
    upload_parser.add_argument("--agent-id", required=True)
    upload_parser.add_argument("--key-file", type=Path, required=True)
    upload_parser.add_argument("--journal", type=Path, required=True)
    upload_parser.add_argument("--checkpoint", type=Path, required=True)
    upload_parser.add_argument("--limit", type=int, default=MAX_BATCH_EVENTS)
    response_parser = sub.add_parser("respond-once", help="poll and execute one approved native endpoint response command")
    response_parser.add_argument("--url", required=True, help="HTTPS URL ending in /api/firstlight/native-sensors/events")
    response_parser.add_argument("--agent-id", required=True)
    response_parser.add_argument("--key-file", type=Path, required=True)
    response_parser.add_argument("--receipt-file", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "upload" and not 1 <= args.limit <= MAX_BATCH_EVENTS:
        parser.error(f"--limit must be between 1 and {MAX_BATCH_EVENTS}")
    try:
        key = read_sensor_key(args.key_file)
        if args.command == "respond-once":
            result = respond_once(args.url, args.agent_id, key, args.receipt_file)
            print(json.dumps(result, separators=(",", ":")))
            return 0
        events, last_hash, journal_count = pending_events(args.journal, args.checkpoint, args.limit, args.agent_id)
        if not events:
            print(json.dumps({"status": "idle", "pending": 0, "journal_records": journal_count}))
            return 0
        result = upload(args.url, args.agent_id, key, events)
        write_json_atomic(args.checkpoint, {"last_chain_hash": last_hash})
        try:
            if args.journal.stat().st_size > COMPACT_THRESHOLD_BYTES:
                compact_journal(args.journal, last_hash)
        except (ValueError, OSError):
            pass  # retention is best-effort; unacknowledged records are never dropped
        print(json.dumps({"status": "uploaded", "batch_events": len(events), **result}, separators=(",", ":")))
        return 0
    except (ValueError, OSError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
