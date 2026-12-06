"""FIRSTLIGHT first-party native sensor ingestion API.

Sensors authenticate with an individual HMAC key provisioned out of band.
The server maps each sensor to exactly one tenant, case and actor; clients
cannot choose their persistence scope. Event bytes are preserved as private
evidence objects and deduplicated by their canonical SHA-256 digest.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from firstlight_native_protocol import (
    MAX_BODY_BYTES, NativeProtocolError, canonical_json, validate_batch, verify_request,
)
from satark_backend import (
    Case, Evidence, Membership, audit, db_session,
    discard_evidence_object, put_evidence_object, set_rls_user_context, utcnow,
)

router = APIRouter(prefix="/api/firstlight/native-sensors", tags=["FIRSTLIGHT native sensors"])
_SENSOR_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
_MAX_EVENT_AGE = timedelta(days=30)
_MAX_FUTURE_SKEW = timedelta(minutes=5)


def _sensor_registry() -> dict[str, dict[str, str]]:
    raw = os.getenv("FIRSTLIGHT_NATIVE_SENSOR_KEYS", "")
    if not raw:
        raise HTTPException(503, "Native sensor enrollment is not configured.")
    try:
        registry = json.loads(raw)
    except json.JSONDecodeError:
        raise HTTPException(503, "Native sensor enrollment configuration is invalid.") from None
    if not isinstance(registry, dict) or not 1 <= len(registry) <= 5000:
        raise HTTPException(503, "Native sensor enrollment configuration is invalid.")
    clean: dict[str, dict[str, str]] = {}
    for sensor_id, entry in registry.items():
        if not isinstance(sensor_id, str) or not _SENSOR_ID.fullmatch(sensor_id) or not isinstance(entry, dict):
            raise HTTPException(503, "Native sensor enrollment configuration is invalid.")
        if set(entry) != {"key", "tenant_id", "case_id", "actor_id"}:
            raise HTTPException(503, "Native sensor enrollment configuration is invalid.")
        if not all(isinstance(entry.get(k), str) and _UUID.fullmatch(entry[k]) for k in ("tenant_id", "case_id", "actor_id")):
            raise HTTPException(503, "Native sensor enrollment configuration is invalid.")
        key_hex = entry.get("key", "")
        if not isinstance(key_hex, str) or not re.fullmatch(r"[0-9a-f]{64,128}", key_hex):
            raise HTTPException(503, "Native sensor enrollment configuration is invalid.")
        clean[sensor_id] = {**entry, "key": key_hex}
    return clean


@router.post("/events", status_code=202)
async def ingest_native_sensor_events(
    request: Request,
    agent: str = Header(default="", alias="X-FIRSTLIGHT-Agent"),
    timestamp: str = Header(default="", alias="X-FIRSTLIGHT-Timestamp"),
    nonce: str = Header(default="", alias="X-FIRSTLIGHT-Nonce"),
    signature: str = Header(default="", alias="X-FIRSTLIGHT-Signature"),
    db: Session = Depends(db_session),
):
    """Persist signed events from an enrolled first-party sensor."""
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip().lower()
    if scheme != "https" and os.getenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS") != "1":
        raise HTTPException(400, "Native sensor ingestion requires HTTPS.")
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "Native sensor ingestion requires application/json.")
    if not _SENSOR_ID.fullmatch(agent):
        raise HTTPException(401, "Sensor authentication failed.")
    registry = _sensor_registry()
    enrollment = registry.get(agent)
    if enrollment is None:
        raise HTTPException(401, "Sensor authentication failed.")
    chunks: list[bytes] = []
    total_bytes = 0
    async for chunk in request.stream():
        total_bytes += len(chunk)
        if total_bytes > MAX_BODY_BYTES:
            raise HTTPException(413, "Native sensor batch exceeds the 512 KiB limit.")
        chunks.append(chunk)
    raw = b"".join(chunks)
    if not raw:
        raise HTTPException(400, "Native sensor batch is empty.")
    try:
        verify_request(
            bytes.fromhex(enrollment["key"]), timestamp, nonce, raw, signature,
        )
        payload = validate_batch(json.loads(raw.decode("utf-8")))
        if payload["agent_id"] != agent:
            raise NativeProtocolError("authenticated sensor ID does not match the payload")
    except (NativeProtocolError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(401, "Sensor authentication or payload validation failed.") from None

    tenant_id, case_id, actor_id = enrollment["tenant_id"], enrollment["case_id"], enrollment["actor_id"]
    set_rls_user_context(db, actor_id)
    membership = db.scalar(select(Membership).where(
        Membership.tenant_id == tenant_id, Membership.user_id == actor_id,
    ))
    case = db.scalar(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id))
    if not membership or membership.role not in {"owner", "responder", "analyst"} or not case:
        raise HTTPException(503, "Enrolled sensor target is not authorized or no longer exists.")

    now = utcnow()
    normalized_events = []
    for event in payload["events"]:
        observed = datetime.fromtimestamp(event["observed_at_unix"], timezone.utc)
        if observed > now + _MAX_FUTURE_SKEW or observed < now - _MAX_EVENT_AGE:
            raise HTTPException(422, "Event timestamp is outside the accepted 30-day ingestion window.")
        normalized_events.append((event, observed, canonical_json(event)))

    inserted = 0
    duplicates = 0
    created_objects: list[str] = []
    try:
        for event, observed, source_bytes in normalized_events:
            digest = hashlib.sha256(source_bytes).hexdigest()
            existing = db.execute(select(Evidence.id, Evidence.source_sha256).where(
                Evidence.tenant_id == tenant_id, Evidence.case_id == case_id,
                or_(
                    Evidence.source_sha256 == digest,
                    Evidence.metadata_json["event_id"].as_string() == event["event_id"],
                ),
            )).first()
            if existing:
                if not hmac.compare_digest(existing.source_sha256, digest):
                    raise HTTPException(409, "A native sensor event ID was reused with different event content.")
                duplicates += 1
                continue
            evidence_id = str(uuid.uuid4())
            object_key = put_evidence_object(tenant_id, case_id, evidence_id, source_bytes)
            created_objects.append(object_key)
            metadata = {
                "provider": "firstlight-native-sensor",
                "sensor_id": agent,
                "protocol": payload["protocol"],
                "event_id": event["event_id"],
                "raw_sha256": event["raw_sha256"],
                "collector": event["collector"],
                "evidence_class": event["evidence_class"],
                "source_details": event,
                "source_snapshot_preserved": True,
            }
            row = Evidence(
                id=evidence_id, tenant_id=tenant_id, case_id=case_id, object_key=object_key,
                source_label="FIRSTLIGHT Native Sensor", event_kind=event["event_type"],
                observed_at=observed, summary=(event.get("raw_excerpt") or event["event_type"])[:8192],
                source_sha256=digest, size_bytes=len(source_bytes), content_type="application/json",
                original_filename="native-event.json", metadata_json=metadata, created_by=actor_id,
            )
            try:
                with db.begin_nested():
                    db.add(row)
                    db.flush()
            except IntegrityError:
                discard_evidence_object(object_key)
                created_objects.remove(object_key)
                duplicates += 1
                continue
            inserted += 1

        if inserted:
            audit(db, tenant_id, actor_id, "native_sensor.events_ingested", {
                "sensor_id": agent, "case_id": case_id, "inserted": inserted,
                "duplicates": duplicates, "protocol": payload["protocol"],
            })
    except Exception:
        db.rollback()
        for object_key in created_objects:
            discard_evidence_object(object_key)
        raise
    try:
        db.commit()
    except Exception:
        db.rollback()
        # Preserve already-written immutable objects if commit outcome is ambiguous.
        raise
    return {
        "status": "accepted", "sensor_id": agent, "case_id": case_id,
        "received": len(payload["events"]), "persisted": inserted, "duplicates": duplicates,
        "evidence": "private_object_store", "source_authentication": "hmac_sha256",
        "limitations": [
            "HMAC proves possession of the enrolled sensor key, not that the endpoint itself is uncompromised.",
            "Local-source telemetry is only as complete and trustworthy as the endpoint and configured collectors.",
            "This protocol does not provide kernel-level visibility or remote response actions.",
        ],
    }
