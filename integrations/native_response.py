"""First-party guarded response policy for enrolled Linux FIRSTLIGHT sensors.

Only a narrowly scoped, temporary public-IP block is currently supported.
Commands are queued for a specific enrolled sensor; this module never executes
shell commands on the server and does not infer targets from detections.
"""
from __future__ import annotations

import ipaddress
import os
import re
from typing import Any

from cryptography.fernet import Fernet
from satark_backend import NativeSensor


class NativeResponseError(RuntimeError):
    """A safe, user-displayable native response policy failure."""


def live_response_enabled() -> bool:
    return os.getenv("SATARK_ENABLE_LIVE_RESPONSE", "").strip().lower() == "true"


def protected_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = os.getenv("FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS", "").strip()
    if not raw:
        raise NativeResponseError("Configure FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS before enabling native response.")
    try:
        networks = [ipaddress.ip_network(item.strip(), strict=False) for item in raw.split(",") if item.strip()]
    except ValueError:
        raise NativeResponseError("FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS contains an invalid IP or CIDR.") from None
    if not networks:
        raise NativeResponseError("At least one protected management and infrastructure network is required.")
    return networks


def validate_block_target(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise NativeResponseError("A valid IP address is required.")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise NativeResponseError("A valid IP address is required.") from None
    if not address.is_global:
        raise NativeResponseError("Only globally routable IP addresses can be blocked.")
    if any(address.version == network.version and address in network for network in protected_networks()):
        raise NativeResponseError("The target is within a protected management or infrastructure network.")
    return str(address)


def available_response_actions() -> list[str]:
    if not live_response_enabled():
        return []
    try:
        protected_networks()
        keyring = os.getenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS", "").strip()
        active_key = keyring.split(",", 1)[0].strip() if keyring else os.getenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", "").strip()
        Fernet(active_key.encode("ascii"))
    except (NativeResponseError, ValueError, UnicodeEncodeError):
        return []
    return ["native.block_ip"]


def preflight_live_response(action: str, sensor: NativeSensor, payload: dict[str, Any],
                            confirmation: str) -> str:
    if not live_response_enabled():
        raise NativeResponseError("Native live response is disabled. Enable it only after endpoint acceptance.")
    if action != "native.block_ip" or sensor.status != "active" or sensor.revoked_at is not None:
        raise NativeResponseError("Only active enrolled sensors and the native IP block action are supported.")
    if payload.get("sensor_id") != sensor.id or set(payload) != {"sensor_id", "ip_address"}:
        raise NativeResponseError("Response payload must be bound to the exact enrolled sensor.")
    address = validate_block_target(payload.get("ip_address"))
    expected = f"CONFIRM BLOCK_IP {sensor.id} {address}"
    if confirmation != expected:
        raise NativeResponseError(f"Explicit confirmation required: {expected}")
    return address
