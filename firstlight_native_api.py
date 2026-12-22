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
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from cryptography.fernet import Fernet, MultiFernet
from sqlalchemy import delete, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from firstlight_native_protocol import (
    MAX_BODY_BYTES, NativeProtocolError, canonical_json, sign_request, validate_batch, verify_request,
)
from satark_backend import (
    Case, Evidence, Membership, NativeEvent, NativeSensor, NativeSensorNonce, User, audit, current_user, db_session,
    attach_evidence_content, discard_evidence_object, put_evidence_object, require_membership, set_rls_user_context, utcnow,
)

router = APIRouter(prefix="/api/firstlight/native-sensors", tags=["FIRSTLIGHT native sensors"])
_SENSOR_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", re.I)
_MAX_EVENT_AGE = timedelta(days=30)
_MAX_FUTURE_SKEW = timedelta(minutes=5)



def _load_sensor_auth(db: Session, agent: str):
    if db.bind is not None and db.bind.dialect.name == "postgresql":
        sensor_auth = db.execute(
            text("SELECT * FROM public.firstlight_native_sensor_auth(:sensor_id)"),
            {"sensor_id": agent},
        ).mappings().first()
    else:
        sensor_auth = db.get(NativeSensor, agent)
    if not sensor_auth or sensor_auth.status != "active" or sensor_auth.revoked_at is not None:
        raise HTTPException(401, "Sensor authentication failed.")
    try:
        key = _sensor_cipher().decrypt(sensor_auth.key_encrypted.encode("ascii"))
    except Exception:
        raise HTTPException(503, "Enrolled sensor key cannot be decrypted; restore the active/previous FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS keyring before retrying.") from None
    return sensor_auth, key


def _record_sensor_nonce(db: Session, sensor: NativeSensor, nonce: str, now: datetime) -> None:
    if db.scalar(select(NativeSensorNonce.id).where(
        NativeSensorNonce.sensor_id == sensor.id, NativeSensorNonce.nonce == nonce,
    )):
        raise HTTPException(401, "Sensor request nonce has already been used.")
    try:
        with db.begin_nested():
            db.add(NativeSensorNonce(tenant_id=sensor.tenant_id, sensor_id=sensor.id, nonce=nonce))
            db.flush()
    except IntegrityError:
        raise HTTPException(401, "Sensor request nonce has already been used.") from None
    db.execute(delete(NativeSensorNonce).where(
        NativeSensorNonce.sensor_id == sensor.id,
        NativeSensorNonce.created_at < now - timedelta(minutes=10),
    ))
    sensor.last_seen_at = now


def _native_response_ledger():
    from firstlight_response_executor import ResponseLedger
    default_db = str(os.getenv("FIRSTLIGHT_RESPONSE_DB") or ("/data/firstlight-response.sqlite3"))
    return ResponseLedger(default_db)


class SensorEnrollmentInput(BaseModel):
    model_config = {"extra": "forbid", "str_strip_whitespace": True}
    tenant_id: str = Field(pattern=_UUID.pattern)
    case_id: str = Field(pattern=_UUID.pattern)
    name: str = Field(min_length=2, max_length=120)


def _sensor_cipher() -> MultiFernet:
    """Encrypt with the first configured key; decrypt with current and retained keys.

    Set FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS to a comma-separated keyring with the
    active key first and previous keys after it. Keep previous keys until all
    stored sensor credentials have been re-encrypted. The legacy singular
    variable remains supported for single-key deployments.
    """
    configured = os.getenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS", "").strip()
    if configured:
        raw_keys = [item.strip() for item in configured.split(",") if item.strip()]
    else:
        legacy = os.getenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", "").strip()
        raw_keys = [legacy] if legacy else []
    if not raw_keys:
        raise HTTPException(503, "FIRSTLIGHT sensor key encryption is not configured.")
    try:
        return MultiFernet([Fernet(key.encode("ascii")) for key in raw_keys])
    except (ValueError, UnicodeEncodeError):
        raise HTTPException(503, "FIRSTLIGHT sensor key encryption configuration is invalid.") from None


def _set_one_time_secret_headers(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["Vary"] = "Cookie, Authorization"


def _sensor_json(row: NativeSensor) -> dict[str, Any]:
    return {
        "sensor_id": row.id, "tenant_id": row.tenant_id, "case_id": row.case_id,
        "name": row.name, "key_fingerprint": row.key_fingerprint,
        "status": row.status, "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
        "created_at": row.created_at.isoformat(),
    }


@router.get("/enrollments")
def list_sensor_enrollments(
    tenant_id: str = Query(..., pattern=_UUID.pattern),
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    require_membership(db, user, tenant_id, {"owner", "analyst", "responder"})
    rows = db.scalars(
        select(NativeSensor).where(NativeSensor.tenant_id == tenant_id)
        .order_by(NativeSensor.created_at.desc()).limit(5000)
    ).all()
    return {"sensors": [_sensor_json(row) for row in rows]}


@router.post("/enrollments", status_code=201)
def enroll_native_sensor(
    body: SensorEnrollmentInput,
    response: Response,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    _set_one_time_secret_headers(response)
    require_membership(db, user, body.tenant_id, {"owner", "analyst"})
    case = db.scalar(select(Case).where(Case.id == body.case_id, Case.tenant_id == body.tenant_id))
    if not case:
        raise HTTPException(404, "Case not found.")
    sensor_key = secrets.token_bytes(32)
    sensor_id = str(uuid.uuid4())
    row = NativeSensor(
        id=sensor_id, tenant_id=body.tenant_id, case_id=body.case_id,
        actor_id=user.id, name=body.name, key_encrypted=_sensor_cipher().encrypt(sensor_key).decode("ascii"),
        key_fingerprint=hashlib.sha256(sensor_key).hexdigest(),
        status="active", created_by=user.id,
    )
    db.add(row)
    audit(db, body.tenant_id, user.id, "native_sensor.enrolled", {
        "sensor_id": sensor_id, "case_id": body.case_id, "key_fingerprint": row.key_fingerprint,
    })
    db.commit()
    return {
        **_sensor_json(row), "sensor_key": sensor_key.hex(), "key_delivery": "shown_once",
        "warning": "Copy this key to the endpoint secret store now. It cannot be retrieved again.",
    }


@router.post("/enrollments/{sensor_id}/rotate")
def rotate_native_sensor_key(
    sensor_id: str,
    response: Response,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    _set_one_time_secret_headers(response)
    row = db.get(NativeSensor, sensor_id)
    if not row:
        raise HTTPException(404, "Sensor not found.")
    require_membership(db, user, row.tenant_id, {"owner", "analyst"})
    if row.status != "active":
        raise HTTPException(409, "Only active sensors can rotate their keys.")
    sensor_key = secrets.token_bytes(32)
    row.key_encrypted = _sensor_cipher().encrypt(sensor_key).decode("ascii")
    row.key_fingerprint = hashlib.sha256(sensor_key).hexdigest()
    audit(db, row.tenant_id, user.id, "native_sensor.key_rotated", {
        "sensor_id": row.id, "key_fingerprint": row.key_fingerprint,
    })
    db.commit()
    return {
        **_sensor_json(row), "sensor_key": sensor_key.hex(), "key_delivery": "shown_once",
        "warning": "Install this new key on the endpoint immediately. The previous key is invalid now.",
    }


@router.post("/enrollments/{sensor_id}/revoke")
def revoke_native_sensor(
    sensor_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    row = db.get(NativeSensor, sensor_id)
    if not row:
        raise HTTPException(404, "Sensor not found.")
    require_membership(db, user, row.tenant_id, {"owner", "analyst"})
    if row.status != "revoked":
        row.status = "revoked"
        row.revoked_at = utcnow()
        audit(db, row.tenant_id, user.id, "native_sensor.revoked", {"sensor_id": row.id})
        db.commit()
    return _sensor_json(row)


def _signed_response(sensor_key: bytes, payload: dict[str, Any]) -> Response:
    import secrets
    response_body = canonical_json(payload)
    timestamp = f"{int(__import__('time').time()):010d}"
    nonce = secrets.token_hex(16)
    signature = sign_request(sensor_key, timestamp, nonce, response_body)
    return Response(
        content=response_body, media_type="application/json",
        headers={
            "X-FIRSTLIGHT-Response-Timestamp": timestamp,
            "X-FIRSTLIGHT-Response-Nonce": nonce,
            "X-FIRSTLIGHT-Response-Signature": signature,
            "Cache-Control": "no-store",
        },
    )


@router.get("/commands/next")
async def poll_native_response_command(
    request: Request,
    agent: str = Header(default="", alias="X-FIRSTLIGHT-Agent"),
    timestamp: str = Header(default="", alias="X-FIRSTLIGHT-Timestamp"),
    nonce: str = Header(default="", alias="X-FIRSTLIGHT-Nonce"),
    signature: str = Header(default="", alias="X-FIRSTLIGHT-Signature"),
    db: Session = Depends(db_session),
):
    """Authenticate one sensor and deliver at most one approved response command."""
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip().lower()
    if scheme != "https" and os.getenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS") != "1":
        raise HTTPException(400, "Native sensor commands require HTTPS.")
    if not _SENSOR_ID.fullmatch(agent):
        raise HTTPException(401, "Sensor authentication failed.")
    sensor_auth, sensor_key = _load_sensor_auth(db, agent)
    signed_path = b"GET\n/api/firstlight/native-sensors/commands/next"
    try:
        verify_request(sensor_key, timestamp, nonce, signed_path, signature)
    except NativeProtocolError:
        raise HTTPException(401, "Sensor authentication failed.") from None
    tenant_id, actor_id = sensor_auth.tenant_id, sensor_auth.actor_id
    set_rls_user_context(db, actor_id)
    sensor = db.get(NativeSensor, agent)
    if not sensor or sensor.status != "active":
        raise HTTPException(401, "Sensor authentication failed.")
    membership = db.scalar(select(Membership).where(
        Membership.tenant_id == tenant_id, Membership.user_id == actor_id,
    ))
    if not membership or membership.role not in {"owner", "responder", "analyst"}:
        raise HTTPException(503, "Enrolled sensor actor is no longer authorized.")
    now = utcnow()
    _record_sensor_nonce(db, sensor, nonce, now)
    db.commit()
    ledger = _native_response_ledger()
    try:
        command = ledger.claim_next_native_command(agent)
    finally:
        ledger.close()
    return _signed_response(sensor_key, {"status": "ok", "command": command})


@router.post("/commands/{command_id}/result")
async def record_native_response_result(
    command_id: str,
    request: Request,
    agent: str = Header(default="", alias="X-FIRSTLIGHT-Agent"),
    timestamp: str = Header(default="", alias="X-FIRSTLIGHT-Timestamp"),
    nonce: str = Header(default="", alias="X-FIRSTLIGHT-Nonce"),
    signature: str = Header(default="", alias="X-FIRSTLIGHT-Signature"),
    db: Session = Depends(db_session),
):
    """Accept a bounded, signed result from the sensor that received the command."""
    scheme = request.headers.get("x-forwarded-proto", request.url.scheme).split(",")[0].strip().lower()
    if scheme != "https" and os.getenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS") != "1":
        raise HTTPException(400, "Native sensor command results require HTTPS.")
    if not _SENSOR_ID.fullmatch(agent) or not re.fullmatch(r"[0-9a-f-]{36}", command_id, re.I):
        raise HTTPException(401, "Sensor authentication failed.")
    sensor_auth, sensor_key = _load_sensor_auth(db, agent)
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "Native command results require application/json.")
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > 8192:
            raise HTTPException(413, "Native command result exceeds 8 KiB.")
        chunks.append(chunk)
    raw = b"".join(chunks)
    signed_path = f"POST\n/api/firstlight/native-sensors/commands/{command_id}/result\n".encode()
    try:
        verify_request(sensor_key, timestamp, nonce, signed_path + raw, signature)
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict) or set(payload) != {"status", "detail"}:
            raise NativeProtocolError("command result fields are invalid")
        if payload["status"] not in {"applied", "failed", "unknown"}:
            raise NativeProtocolError("command result status is invalid")
        if not isinstance(payload["detail"], str) or not 1 <= len(payload["detail"]) <= 500:
            raise NativeProtocolError("command result detail is invalid")
    except (NativeProtocolError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(401, "Sensor authentication or command result validation failed.") from None
    set_rls_user_context(db, sensor_auth.actor_id)
    sensor = db.get(NativeSensor, agent)
    membership = db.scalar(select(Membership).where(
        Membership.tenant_id == sensor_auth.tenant_id,
        Membership.user_id == sensor_auth.actor_id,
    )) if sensor else None
    if (not sensor or sensor.status != "active" or sensor.revoked_at is not None
            or sensor.tenant_id != sensor_auth.tenant_id
            or sensor.case_id != sensor_auth.case_id
            or not membership or membership.role not in {"owner", "responder", "analyst"}):
        raise HTTPException(401, "Sensor authentication failed.")
    now = utcnow()
    _record_sensor_nonce(db, sensor, nonce, now)
    ledger = _native_response_ledger()
    try:
        result = ledger.complete_native_command(
            command_id, sensor_id=agent, status=payload["status"], detail=payload["detail"],
        )
    except Exception:
        db.rollback()
        raise
    finally:
        ledger.close()
    db.commit()
    return _signed_response(sensor_key, {"status": "recorded", **result})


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
    sensor_auth, sensor_key = _load_sensor_auth(db, agent)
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
            sensor_key, timestamp, nonce, raw, signature,
        )
        payload = validate_batch(json.loads(raw.decode("utf-8")))
        if payload["agent_id"] != agent:
            raise NativeProtocolError("authenticated sensor ID does not match the payload")
    except (NativeProtocolError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(401, "Sensor authentication or payload validation failed.") from None

    tenant_id, case_id, actor_id = sensor_auth.tenant_id, sensor_auth.case_id, sensor_auth.actor_id
    set_rls_user_context(db, actor_id)
    sensor = db.get(NativeSensor, agent)
    if not sensor or sensor.status != "active" or sensor.revoked_at is not None:
        raise HTTPException(401, "Sensor authentication failed.")
    membership = db.scalar(select(Membership).where(
        Membership.tenant_id == tenant_id, Membership.user_id == actor_id,
    ))
    case = db.scalar(select(Case).where(Case.id == case_id, Case.tenant_id == tenant_id))
    if not membership or membership.role not in {"owner", "responder", "analyst"} or not case:
        raise HTTPException(503, "Enrolled sensor target is not authorized or no longer exists.")

    now = utcnow()
    _record_sensor_nonce(db, sensor, nonce, now)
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
        for event, observed, _ in normalized_events:
            # Stored content binds the authenticated sensor, so identical raw
            # records from two endpoints never collapse into one evidence row.
            source_bytes = canonical_json({"sensor_id": agent, "event": event})
            digest = hashlib.sha256(source_bytes).hexdigest()
            existing = db.execute(select(NativeEvent.content_sha256).where(
                NativeEvent.sensor_id == agent, NativeEvent.event_id == event["event_id"],
            )).first()
            if existing:
                if not hmac.compare_digest(existing.content_sha256, digest):
                    raise HTTPException(409, "A native sensor event ID was reused with different event content.")
                duplicates += 1
                continue
            evidence_id = str(uuid.uuid4())
            object_key = put_evidence_object(tenant_id, case_id, evidence_id, source_bytes)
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
                    attach_evidence_content(db, object_key, tenant_id, evidence_id, source_bytes)
                    db.add(NativeEvent(tenant_id=tenant_id, sensor_id=agent, event_id=event["event_id"],
                                       content_sha256=digest, evidence_id=evidence_id))
                    db.flush()
            except IntegrityError:
                # The unique (sensor_id, event_id) constraint is the authority: a
                # concurrent upload committed first. The loser's object is unreferenced.
                discard_evidence_object(object_key)
                winner = db.execute(select(NativeEvent.content_sha256).where(
                    NativeEvent.sensor_id == agent, NativeEvent.event_id == event["event_id"],
                )).first()
                if winner is None or not hmac.compare_digest(winner.content_sha256, digest):
                    raise HTTPException(409, "A native sensor event ID was reused with different event content.") from None
                duplicates += 1
                continue
            created_objects.append(object_key)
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
