"""FIRSTLIGHT's independently authored native sensor wire protocol.

This module deliberately implements a small, auditable event-ingest contract. It
does not import, embed, wrap, or emulate any third-party EDR or SIEM agent code. HTTPS is mandatory at the
transport boundary; HMAC binds the exact request body to an enrolled sensor key.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
import time
from typing import Any

PROTOCOL_VERSION = "firstlight.sensor.v1"
MAX_BATCH_EVENTS = 500
MAX_BODY_BYTES = 512 * 1024
MAX_EVENT_BYTES = 16 * 1024
MAX_CLOCK_SKEW_SECONDS = 300
_AGENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_NONCE = re.compile(r"^[0-9a-f]{32,64}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_ALLOWED_EVENT_TYPES = {
    "auth_failed", "auth_success", "privilege_use", "session_change",
    "file_added", "file_modified", "file_missing", "process_start",
    "process_end", "service_change", "network_connection", "sensor_health",
}


class NativeProtocolError(ValueError):
    """A request failed native sensor protocol validation."""


def canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError, UnicodeError) as exc:
        raise NativeProtocolError("request must contain canonical JSON values") from exc


def validate_batch(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict) or set(payload) != {"protocol", "agent_id", "events"}:
        raise NativeProtocolError("payload must contain exactly protocol, agent_id and events")
    if payload.get("protocol") != PROTOCOL_VERSION:
        raise NativeProtocolError("unsupported native sensor protocol version")
    agent_id = payload.get("agent_id")
    if not isinstance(agent_id, str) or not _AGENT_ID.fullmatch(agent_id):
        raise NativeProtocolError("agent_id is invalid")
    events = payload.get("events")
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_BATCH_EVENTS:
        raise NativeProtocolError("events must contain between 1 and 500 records")
    seen: set[str] = set()
    for event in events:
        if not isinstance(event, dict):
            raise NativeProtocolError("each event must be a JSON object")
        required = {"schema", "event_id", "observed_at_unix", "source", "event_type",
                    "severity", "raw_sha256", "collector", "evidence_class"}
        if not required.issubset(event):
            raise NativeProtocolError("event is missing required provenance fields")
        if event.get("schema") != "satark.native-event.v1":
            raise NativeProtocolError("unsupported event schema")
        event_id = event.get("event_id")
        if not isinstance(event_id, str) or not _SHA256.fullmatch(event_id) or event_id in seen:
            raise NativeProtocolError("event IDs must be unique lowercase SHA-256 digests")
        seen.add(event_id)
        timestamp = event.get("observed_at_unix")
        if isinstance(timestamp, bool) or not isinstance(timestamp, int) or not 0 <= timestamp <= 4_102_444_800:
            raise NativeProtocolError("event timestamp is invalid")
        if event.get("event_type") not in _ALLOWED_EVENT_TYPES:
            raise NativeProtocolError("event_type is not supported by this protocol version")
        if event.get("severity") not in {"info", "low", "medium", "high", "critical"}:
            raise NativeProtocolError("event severity is invalid")
        if not isinstance(event.get("source"), str) or not 1 <= len(event["source"]) <= 512:
            raise NativeProtocolError("event source is invalid")
        if not isinstance(event.get("collector"), str) or not 1 <= len(event["collector"]) <= 80:
            raise NativeProtocolError("collector identity is invalid")
        if event.get("evidence_class") != "observed_local_source":
            raise NativeProtocolError("event evidence_class is invalid")
        if not _SHA256.fullmatch(str(event.get("raw_sha256", ""))):
            raise NativeProtocolError("raw_sha256 must be a lowercase SHA-256 digest")
        raw_excerpt = event.get("raw_excerpt", "")
        if not isinstance(raw_excerpt, str) or len(raw_excerpt.encode("utf-8")) > 4096:
            raise NativeProtocolError("raw_excerpt exceeds the 4 KiB limit")
        if len(canonical_json(event)) > MAX_EVENT_BYTES:
            raise NativeProtocolError("event exceeds the 16 KiB limit")
    encoded = canonical_json(payload)
    if len(encoded) > MAX_BODY_BYTES:
        raise NativeProtocolError("batch exceeds the 512 KiB limit")
    return payload


def signing_material(timestamp: str, nonce: str, body: bytes) -> bytes:
    if not isinstance(timestamp, str) or not re.fullmatch(r"[0-9]{10}", timestamp):
        raise NativeProtocolError("request timestamp must be a 10-digit Unix timestamp")
    if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
        raise NativeProtocolError("request nonce must be 32–64 lowercase hexadecimal characters")
    if not isinstance(body, bytes) or len(body) > MAX_BODY_BYTES:
        raise NativeProtocolError("request body is invalid or oversized")
    return timestamp.encode("ascii") + b"\n" + nonce.encode("ascii") + b"\n" + body


def sign_request(key: bytes, timestamp: str, nonce: str, body: bytes) -> str:
    if not isinstance(key, bytes) or len(key) < 32:
        raise NativeProtocolError("sensor key must contain at least 32 random bytes")
    return hmac.new(key, signing_material(timestamp, nonce, body), hashlib.sha256).hexdigest()


def verify_request(
    key: bytes, timestamp: str, nonce: str, body: bytes, signature: str,
    *, now: int | None = None, max_clock_skew: int = MAX_CLOCK_SKEW_SECONDS,
) -> None:
    if not isinstance(key, bytes) or len(key) < 32:
        raise NativeProtocolError("sensor key is not configured securely")
    if not isinstance(signature, str) or not _SHA256.fullmatch(signature):
        raise NativeProtocolError("request signature is malformed")
    material = signing_material(timestamp, nonce, body)
    current = int(time.time()) if now is None else int(now)
    issued = int(timestamp)
    if abs(current - issued) > max_clock_skew:
        raise NativeProtocolError("request timestamp is outside the permitted clock-skew window")
    expected = hmac.new(key, material, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, signature):
        raise NativeProtocolError("request signature verification failed")


def create_signed_batch(agent_id: str, events: list[dict[str, Any]], key: bytes,
                        *, timestamp: int | None = None, nonce: str | None = None) -> tuple[bytes, dict[str, str]]:
    """Create canonical bytes and authentication headers for an HTTPS POST."""
    import secrets

    payload = validate_batch({"protocol": PROTOCOL_VERSION, "agent_id": agent_id, "events": events})
    body = canonical_json(payload)
    issued = int(time.time()) if timestamp is None else int(timestamp)
    issued_text = f"{issued:010d}"
    request_nonce = secrets.token_hex(16) if nonce is None else nonce
    signature = sign_request(key, issued_text, request_nonce, body)
    return body, {
        "X-FIRSTLIGHT-Agent": agent_id,
        "X-FIRSTLIGHT-Timestamp": issued_text,
        "X-FIRSTLIGHT-Nonce": request_nonce,
        "X-FIRSTLIGHT-Signature": signature,
        "Content-Type": "application/json",
    }
