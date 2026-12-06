"""Offline, versioned MITRE ATT&CK context used by FIRSTLIGHT rule metadata.

This module loads only the curated snapshot committed with the application. It
never fetches remote intelligence at runtime and never treats a mapping as proof.
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re
from typing import Any

_CATALOG_PATH = Path(__file__).resolve().parent / "data" / "firstlight" / "attack-techniques.json"


def _load_catalog() -> dict[str, dict[str, Any]]:
    payload = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
    if payload.get("schema_version") != 1 or not isinstance(payload.get("techniques"), list):
        raise ValueError("Unsupported FIRSTLIGHT ATT&CK catalog schema")
    records: dict[str, dict[str, Any]] = {}
    for item in payload["techniques"]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise ValueError("Malformed ATT&CK technique record")
        if item["id"] in records:
            raise ValueError(f"Duplicate ATT&CK technique ID: {item['id']}")
        records[item["id"]] = item
    return records


_TECHNIQUES = _load_catalog()


def get_technique_context(technique_ids: list[str]) -> list[dict[str, Any]]:
    """Return defensive copies of the local ATT&CK references for supplied IDs."""
    return [deepcopy(_TECHNIQUES[item]) for item in technique_ids if item in _TECHNIQUES]


def validate_attack_catalog() -> None:
    """Validate provenance, identifiers, required metadata and source links."""
    payload = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
    snapshot = payload.get("snapshot", {})
    if snapshot.get("release") != "20.1" or not snapshot.get("source_release"):
        raise ValueError("ATT&CK snapshot provenance is incomplete")
    if not snapshot.get("copyright_notice") or not snapshot.get("terms_of_use"):
        raise ValueError("ATT&CK attribution and terms-of-use notice are required")
    for technique_id, item in _TECHNIQUES.items():
        if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", technique_id):
            raise ValueError(f"Invalid ATT&CK technique ID: {technique_id}")
        if not all(isinstance(item.get(field), str) and item[field].strip() for field in ("name", "description", "url")):
            raise ValueError(f"Incomplete ATT&CK metadata: {technique_id}")
        if not item["url"].startswith("https://attack.mitre.org/techniques/"):
            raise ValueError(f"Unexpected ATT&CK source URL: {technique_id}")
        if not isinstance(item.get("tactics"), list) or not item["tactics"]:
            raise ValueError(f"Missing ATT&CK tactic mapping: {technique_id}")
