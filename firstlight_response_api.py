"""Authenticated FIRSTLIGHT response approval API.

The API is disabled by default. It never derives targets from investigation output.
Every action is bound to a case, requires four-eyes approval, an explicit target
confirmation, a third execution identity, and a durable at-most-once ledger.
"""
from __future__ import annotations

import os
import tempfile
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, Iterator

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from firstlight_response_executor import ResponseApproval, ResponseExecutionError, ResponseLedger
from integrations.native_response import (
    NativeResponseError, available_response_actions, preflight_live_response, live_response_enabled,
)
from satark_backend import Case, NativeSensor, User, db_session, current_user, require_membership

router = APIRouter(prefix="/api/firstlight/live-response", tags=["FIRSTLIGHT guarded response"])


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    tenant_id: str = Field(min_length=36, max_length=36)
    case_id: str = Field(min_length=36, max_length=36)
    action: str = Field(min_length=1, max_length=64)
    target: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=1000)
    payload: dict[str, Any] = Field(default_factory=dict)
    idempotency_key: str = Field(min_length=8, max_length=128)
    expires_in_seconds: int = Field(default=600, ge=30, le=86400)


class ApprovalDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    tenant_id: str
    case_id: str
    approval_id: str
    decision: str
    reason: str = Field(min_length=1, max_length=1000)


class ExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    tenant_id: str
    case_id: str
    approval_id: str
    confirmation: str = Field(min_length=1, max_length=600)


class VerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    tenant_id: str
    case_id: str
    approval_id: str
    status: str
    provider_reference: str = Field(min_length=1, max_length=256)
    detail: str = Field(min_length=1, max_length=500)


@contextmanager
def _ledger_scope() -> Iterator[ResponseLedger]:
    default_db = str(Path(tempfile.gettempdir()) / "satark" / "firstlight-response.sqlite3")
    path = os.getenv("FIRSTLIGHT_RESPONSE_DB") or default_db
    ledger = ResponseLedger(path)
    try:
        yield ledger
    finally:
        ledger.close()


def recover_interrupted_executions() -> int:
    """Fail closed after restart; an in-flight provider request is never retried."""
    with _ledger_scope() as ledger:
        return ledger.recover_interrupted_executions()


def _case_access(db: Session, user: User, tenant_id: str, case_id: str, roles: set[str]) -> None:
    require_membership(db, user, tenant_id, roles)
    case = db.scalar(select(Case.id).where(Case.id == case_id, Case.tenant_id == tenant_id))
    if not case:
        raise HTTPException(404, "Case not found.")


def _approval_json(item: ResponseApproval) -> dict[str, Any]:
    return asdict(item)


@router.get("/status")
def response_status(
    tenant_id: str,
    case_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    _case_access(db, user, tenant_id, case_id, {"owner", "responder", "analyst", "viewer"})
    actions = available_response_actions()
    return {
        "enabled": live_response_enabled(),
        "credentials_configured": bool(actions),
        "provider": "FIRSTLIGHT Native Linux Response",
        "actions": actions,
        "execution_policy": "four-eyes approval, separate executor, exact target confirmation, at-most-once",
        "default_mode": "disabled",
    }


@router.get("/approvals")
def list_response_approvals(
    tenant_id: str,
    case_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    _case_access(db, user, tenant_id, case_id, {"owner", "responder", "analyst", "viewer"})
    with _ledger_scope() as ledger:
        items = ledger.list_approvals(tenant_id=tenant_id, case_id=case_id)
    return {"approvals": [_approval_json(item) for item in items]}


@router.post("/approvals", status_code=201)
def request_response_approval(
    body: ApprovalRequest,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    _case_access(db, user, body.tenant_id, body.case_id, {"owner", "responder", "analyst"})
    if body.action not in available_response_actions():
        raise HTTPException(409, "The requested native response action is not enabled or configured.")
    sensor_id = body.payload.get("sensor_id") if isinstance(body.payload, dict) else None
    sensor = db.get(NativeSensor, sensor_id) if isinstance(sensor_id, str) else None
    if not sensor or sensor.status != "active" or sensor.revoked_at is not None:
        raise HTTPException(404, "An active enrolled native sensor is required.")
    if sensor.tenant_id != body.tenant_id or sensor.case_id != body.case_id or body.target != sensor.id:
        raise HTTPException(403, "Response target must be the enrolled sensor assigned to this tenant and case.")
    try:
        preflight_live_response(body.action, sensor, body.payload, "")
    except NativeResponseError as exc:
        if "Explicit confirmation required" not in str(exc):
            raise HTTPException(422, str(exc)) from None
    with _ledger_scope() as ledger:
        try:
            item = ledger.create_approval(
                tenant_id=body.tenant_id, case_id=body.case_id, requested_by=user.id,
                action=body.action, target=body.target, reason=body.reason,
                payload=body.payload, idempotency_key=body.idempotency_key,
                expires_in_seconds=body.expires_in_seconds,
            )
        except ResponseExecutionError as exc:
            raise HTTPException(409, str(exc)) from None
    return {"approval": _approval_json(item), "live_execution_enabled": live_response_enabled()}


@router.patch("/approvals")
def decide_response_approval(
    body: ApprovalDecision,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    if body.decision not in {"approved", "denied"}:
        raise HTTPException(422, "decision must be approved or denied")
    _case_access(db, user, body.tenant_id, body.case_id, {"owner", "responder"})
    with _ledger_scope() as ledger:
        try:
            item = ledger.decide(
                body.approval_id, tenant_id=body.tenant_id, case_id=body.case_id,
                decided_by=user.id, approve=body.decision == "approved",
                decision_reason=body.reason,
            )
        except ResponseExecutionError as exc:
            raise HTTPException(409, str(exc)) from None
    return {"approval": _approval_json(item)}


@router.post("/execute")
def execute_response(
    body: ExecuteRequest,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    _case_access(db, user, body.tenant_id, body.case_id, {"owner", "responder"})
    with _ledger_scope() as ledger:
        try:
            approval = ledger.get_approval(body.approval_id, tenant_id=body.tenant_id, case_id=body.case_id)
            if user.id in {approval.requested_by, approval.approved_by}:
                raise HTTPException(403, "A separate third operator must execute the approved response.")
            sensor_id = approval.payload.get("sensor_id")
            sensor = db.get(NativeSensor, sensor_id) if isinstance(sensor_id, str) else None
            if not sensor or sensor.tenant_id != body.tenant_id or sensor.case_id != body.case_id:
                raise HTTPException(409, "The enrolled native sensor no longer matches this approval.")
            try:
                preflight_live_response(approval.action, sensor, dict(approval.payload), body.confirmation)
            except NativeResponseError as exc:
                raise HTTPException(503, str(exc)) from None

            def handler(item: ResponseApproval) -> dict[str, Any]:
                command_id = ledger.enqueue_native_command(
                    item, sensor_id=sensor_id, executor_id=user.id,
                )
                return {
                    "status": "submitted", "provider_reference": command_id,
                    "detail": "Command queued for the enrolled native sensor. Endpoint receipt and independent verification are still pending.",
                }

            outcome = ledger.execute_approved(
                body.approval_id, tenant_id=body.tenant_id, case_id=body.case_id,
                executor_id=user.id, handler=handler,
            )
        except HTTPException:
            raise
        except ResponseExecutionError as exc:
            raise HTTPException(409, str(exc)) from None
    return {
        "outcome": asdict(outcome),
        "message": "The command is queued for the enrolled endpoint. A sensor result is not independent proof of containment; obtain separate operator verification.",
    }


@router.post("/verify")
def verify_response(
    body: VerificationRequest,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    _case_access(db, user, body.tenant_id, body.case_id, {"owner", "responder"})
    with _ledger_scope() as ledger:
        try:
            item = ledger.record_verification(
                body.approval_id, tenant_id=body.tenant_id, case_id=body.case_id,
                verifier_id=user.id, status=body.status,
                provider_reference=body.provider_reference, detail=body.detail,
            )
        except ResponseExecutionError as exc:
            raise HTTPException(409, str(exc)) from None
    return {
        "approval": _approval_json(item),
        "verification_kind": "independent_operator_attestation",
        "note": "The operator must independently inspect the endpoint and record the result. SATARK does not infer containment from a sensor acknowledgement.",
    }


@router.get("/audit")
def response_audit(
    tenant_id: str,
    case_id: str,
    user: User = Depends(current_user),
    db: Session = Depends(db_session),
):
    _case_access(db, user, tenant_id, case_id, {"owner", "responder", "analyst", "viewer"})
    with _ledger_scope() as ledger:
        events = ledger.list_audit_events(tenant_id=tenant_id, case_id=case_id)
        valid = ledger.verify_audit_chain()
    return {"events": events, "chain_valid": valid, "chain_scope": "whole local response ledger"}
