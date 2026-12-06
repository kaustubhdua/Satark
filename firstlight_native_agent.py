#!/usr/bin/env python3
"""Upload a verified SATARK native sensor journal to FIRSTLIGHT over HTTPS.

The collector and uploader are separate: collection can continue offline, and
the upload cursor advances only after the server acknowledges a durable batch.
"""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, Request, build_opener
import ssl

from firstlight_native_protocol import MAX_BATCH_EVENTS, MAX_BODY_BYTES, PROTOCOL_VERSION, canonical_json, create_signed_batch
from satark_native_sensor import _open_regular_nofollow, load_json, verify_hash_chain, write_json_atomic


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
    valid, count = verify_hash_chain(journal)
    if not valid:
        raise ValueError("sensor journal hash chain is invalid")
    state = load_json(checkpoint)
    cursor = state.get("last_chain_hash", "0" * 64)
    if not isinstance(cursor, str) or len(cursor) != 64:
        raise ValueError("upload checkpoint is malformed")
    events = []
    last_hash = cursor
    cursor_seen = cursor == "0" * 64
    fd = _open_regular_nofollow(journal)
    with os.fdopen(fd, "rb") as handle:
        for raw in handle:
            try:
                item = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError):
                raise ValueError("sensor journal contains malformed JSON") from None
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="HTTPS URL ending in /api/firstlight/native-sensors/events")
    parser.add_argument("--agent-id", required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--journal", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--limit", type=int, default=MAX_BATCH_EVENTS)
    args = parser.parse_args(argv)
    if not 1 <= args.limit <= MAX_BATCH_EVENTS:
        parser.error(f"--limit must be between 1 and {MAX_BATCH_EVENTS}")
    try:
        key = read_sensor_key(args.key_file)
        events, last_hash, journal_count = pending_events(args.journal, args.checkpoint, args.limit, args.agent_id)
        if not events:
            print(json.dumps({"status": "idle", "pending": 0, "journal_records": journal_count}))
            return 0
        result = upload(args.url, args.agent_id, key, events)
        write_json_atomic(args.checkpoint, {"last_chain_hash": last_hash})
        print(json.dumps({"status": "uploaded", "batch_events": len(events), **result}, separators=(",", ":")))
        return 0
    except (ValueError, OSError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
