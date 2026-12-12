from __future__ import annotations

from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool

import satark_backend as backend
import firstlight_response_api as response_api
from firstlight_api import app


@pytest.fixture()
def response_app(monkeypatch, tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    backend.SessionLocal.configure(bind=engine)
    backend.Base.metadata.drop_all(engine)
    backend.Base.metadata.create_all(engine)
    monkeypatch.setenv("FIRSTLIGHT_RESPONSE_DB", str(tmp_path / "response.sqlite3"))
    monkeypatch.delenv("SATARK_ENABLE_LIVE_RESPONSE", raising=False)
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128")
    encryption_key = Fernet.generate_key()
    monkeypatch.setenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", encryption_key.decode())

    db = backend.SessionLocal()
    users = []
    for index in range(1, 5):
        user = backend.User(email=f"operator{index}@example.test", password_hash="not-used")
        db.add(user)
        db.flush()
        users.append(user)
    tenant = backend.Tenant(name="FIRSTLIGHT lab", created_by=users[0].id)
    db.add(tenant)
    db.flush()
    for user, role in zip(users, ("analyst", "owner", "responder", "owner")):
        db.add(backend.Membership(tenant_id=tenant.id, user_id=user.id, role=role))
    case = backend.Case(tenant_id=tenant.id, title="Authorized lab incident", created_by=users[0].id)
    db.add(case)
    db.flush()
    sensor_key = b"n" * 32
    sensor = backend.NativeSensor(
        tenant_id=tenant.id, case_id=case.id, actor_id=users[0].id,
        name="Disposable Linux lab endpoint",
        key_encrypted=Fernet(encryption_key).encrypt(sensor_key).decode(),
        key_fingerprint=__import__("hashlib").sha256(sensor_key).hexdigest(),
        status="active", created_by=users[0].id,
    )
    db.add(sensor)
    db.commit()
    ids = {
        "tenant": tenant.id,
        "case": case.id,
        "users": [user.id for user in users],
        "sensor": sensor.id,
    }
    db.close()

    active_user = [None]

    def override_user():
        return active_user[0]

    def override_db():
        session = backend.SessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[response_api.current_user] = override_user
    app.dependency_overrides[response_api.db_session] = override_db
    with TestClient(app) as client:
        yield client, ids, active_user
    app.dependency_overrides.clear()
    backend.Base.metadata.drop_all(engine)
    engine.dispose()
    backend.SessionLocal.configure(bind=backend.engine)


def test_native_response_requires_four_eyes_and_endpoint_acknowledgement(response_app, monkeypatch):
    client, ids, active_user = response_app
    tenant_id, case_id, sensor_id = ids["tenant"], ids["case"], ids["sensor"]
    requester, approver, executor, verifier = ids["users"]
    active_user[0] = SimpleNamespace(id=requester)

    status = client.get(f"/api/firstlight/live-response/status?tenant_id={tenant_id}&case_id={case_id}")
    assert status.status_code == 200
    assert status.json()["enabled"] is False
    assert status.json()["provider"] == "FIRSTLIGHT Native Linux Response"

    monkeypatch.setenv("SATARK_ENABLE_LIVE_RESPONSE", "true")
    created = client.post("/api/firstlight/live-response/approvals", json={
        "tenant_id": tenant_id,
        "case_id": case_id,
        "action": "native.block_ip",
        "target": sensor_id,
        "reason": "Block a confirmed malicious external source on the disposable lab endpoint.",
        "payload": {"sensor_id": sensor_id, "ip_address": "8.8.8.8"},
        "idempotency_key": "native-response-test-0001",
        "expires_in_seconds": 600,
    })
    assert created.status_code == 201
    approval_id = created.json()["approval"]["approval_id"]

    active_user[0] = SimpleNamespace(id=approver)
    decision = client.patch("/api/firstlight/live-response/approvals", json={
        "tenant_id": tenant_id, "case_id": case_id, "approval_id": approval_id,
        "decision": "approved", "reason": "Reviewed the authorized endpoint evidence.",
    })
    assert decision.status_code == 200
    assert decision.json()["approval"]["status"] == "approved"

    monkeypatch.setenv("SATARK_ENABLE_LIVE_RESPONSE", "false")
    active_user[0] = SimpleNamespace(id=executor)
    blocked = client.post("/api/firstlight/live-response/execute", json={
        "tenant_id": tenant_id, "case_id": case_id, "approval_id": approval_id,
        "confirmation": f"CONFIRM BLOCK_IP {sensor_id} 8.8.8.8",
    })
    assert blocked.status_code == 503

    with response_api._ledger_scope() as ledger:
        assert ledger.get_approval(approval_id, tenant_id=tenant_id, case_id=case_id).status == "approved"

    monkeypatch.setenv("SATARK_ENABLE_LIVE_RESPONSE", "true")
    executed = client.post("/api/firstlight/live-response/execute", json={
        "tenant_id": tenant_id, "case_id": case_id, "approval_id": approval_id,
        "confirmation": f"CONFIRM BLOCK_IP {sensor_id} 8.8.8.8",
    })
    assert executed.status_code == 200
    assert executed.json()["outcome"]["status"] == "submitted"
    command_id = executed.json()["outcome"]["provider_reference"]

    with response_api._ledger_scope() as ledger:
        command = ledger.claim_next_native_command(sensor_id)
        assert command["command_id"] == command_id
        assert command["payload"]["ip_address"] == "8.8.8.8"
        assert ledger.claim_next_native_command(sensor_id) is None
        ledger.complete_native_command(
            command_id, sensor_id=sensor_id, status="applied",
            detail="temporary nftables block installed",
        )

    active_user[0] = SimpleNamespace(id=verifier)
    verified = client.post("/api/firstlight/live-response/verify", json={
        "tenant_id": tenant_id, "case_id": case_id, "approval_id": approval_id,
        "status": "verified", "provider_reference": command_id,
        "detail": "Independently checked the nftables table and confirmed the temporary block.",
    })
    assert verified.status_code == 200
    assert verified.json()["approval"]["status"] == "verified"
    assert verified.json()["verification_kind"] == "independent_operator_attestation"

    listing = client.get(f"/api/firstlight/live-response/approvals?tenant_id={tenant_id}&case_id={case_id}")
    assert listing.status_code == 200
    assert len(listing.json()["approvals"]) == 1
    audit = client.get(f"/api/firstlight/live-response/audit?tenant_id={tenant_id}&case_id={case_id}")
    assert audit.status_code == 200
    assert audit.json()["chain_valid"] is True
    event_types = [event["event_type"] for event in audit.json()["events"]]
    assert "native_command.queued" in event_types
    assert "native_command.delivered" in event_types
    assert "native_command.applied" in event_types
    assert "verification.verified" in event_types


def test_native_response_rejects_protected_and_non_global_targets(response_app, monkeypatch):
    client, ids, active_user = response_app
    active_user[0] = SimpleNamespace(id=ids["users"][0])
    monkeypatch.setenv("SATARK_ENABLE_LIVE_RESPONSE", "true")
    base = {
        "tenant_id": ids["tenant"], "case_id": ids["case"],
        "action": "native.block_ip", "target": ids["sensor"],
        "reason": "Test protected target rejection",
        "payload": {"sensor_id": ids["sensor"], "ip_address": "10.1.2.3"},
        "idempotency_key": "native-response-test-0002",
    }
    rejected = client.post("/api/firstlight/live-response/approvals", json=base)
    assert rejected.status_code == 422
    base["payload"]["ip_address"] = "127.0.0.1"
    base["idempotency_key"] = "native-response-test-0003"
    rejected = client.post("/api/firstlight/live-response/approvals", json=base)
    assert rejected.status_code == 422


def test_response_api_rejects_unknown_actions(response_app):
    client, ids, active_user = response_app
    active_user[0] = SimpleNamespace(id=ids["users"][0])
    body = {
        "tenant_id": ids["tenant"], "case_id": ids["case"],
        "action": "shell.execute", "target": "host", "reason": "Not permitted",
        "payload": {"command": "whoami"}, "idempotency_key": "native-response-test-0004",
    }
    rejected = client.post("/api/firstlight/live-response/approvals", json=body)
    assert rejected.status_code == 409
