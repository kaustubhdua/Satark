"""Deterministic cross-engine indicator correlation for FIRSTLIGHT.

Links integrity-verified evidence items that share concrete observables
(IPv4 addresses, domains, SHA-256 digests, user accounts, or endpoint agent/host IDs).
Never invents relationships from single-item or tampered records.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

IPV4_RE = re.compile(r"(?<![.\d])((?:\d{1,3}\.){3}\d{1,3})(?![.\d])")
SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?::\d+)?(?:/[^\s]*)?", re.IGNORECASE)


def _extract_indicators(record: dict[str, Any]) -> list[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    summary = str(record.get("summary") or "")
    details = record.get("details") if isinstance(record.get("details"), dict) else {}

    searchable_parts = [summary]
    for key, val in details.items():
        if isinstance(val, (str, int, float)):
            searchable_parts.append(str(val))
    blob = " ".join(searchable_parts)

    for match in IPV4_RE.findall(blob):
        try:
            addr = ipaddress.ip_address(match)
            if addr.version == 4:
                found.add(("ipv4", str(addr)))
        except ValueError:
            pass

    for digest in SHA256_RE.findall(blob):
        found.add(("sha256", digest.lower()))

    for host in URL_HOST_RE.findall(blob):
        clean = host.lower().strip(".")
        if clean.startswith("www."):
            clean = clean[4:]
        if clean:
            found.add(("domain", clean))

    for key in ("domain", "host", "hostname"):
        val = details.get(key)
        if isinstance(val, str) and "." in val and " " not in val.strip():
            found.add(("domain", val.strip().lower().lstrip("www.")))

    for key in ("user", "username", "account"):
        val = details.get(key)
        if isinstance(val, str) and val.strip():
            found.add(("account", val.strip().lower()))

    agent = details.get("agent_id")
    if isinstance(agent, str) and agent.strip():
        found.add(("agent", agent.strip()))

    return sorted(found)


def correlate_indicators(valid_records: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    """Return indicators observed across >= 2 distinct integrity-verified records."""
    by_indicator: dict[tuple[str, str], dict[str, Any]] = {}
    for evidence_id, record in valid_records:
        if not evidence_id or not isinstance(record, dict):
            continue
        source = str(record.get("source") or "unknown")
        for kind, value in _extract_indicators(record):
            bucket = by_indicator.setdefault(
                (kind, value),
                {"indicator_type": kind, "indicator_value": value, "evidence_ids": [], "sources": []},
            )
            if evidence_id not in bucket["evidence_ids"]:
                bucket["evidence_ids"].append(evidence_id)
            if source not in bucket["sources"]:
                bucket["sources"].append(source)

    correlations = []
    for (_, _), entry in sorted(by_indicator.items(), key=lambda kv: (-len(kv[1]["evidence_ids"]), kv[0])):
        if len(entry["evidence_ids"]) < 2:
            continue
        cross_source = len(entry["sources"]) > 1
        correlations.append({
            **entry,
            "cross_source": cross_source,
            "reason": (
                f"Shared {entry['indicator_type']} '{entry['indicator_value']}' observed across "
                f"{len(entry['evidence_ids'])} verified evidence items ({', '.join(entry['sources'])})."
            ),
        })
    return correlations[:100]
