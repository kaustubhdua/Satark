from __future__ import annotations

import json
import time

from fastapi import FastAPI
from fastapi.testclient import TestClient

from firstlight_native_api import _sensor_registry, router
from satark_backend import db_session


TENANT = "11111111-1111-4111-8111-111111111111"
CASE = "22222222-2222-4222-8222-222222222222"
ACTOR = "33333333-3333-4333-8333-333333333333"


def app_client():
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[db_session] = lambda: object()
    return TestClient(app)


def registry(key: str = "ab" * 32):
    return json.dumps({
        "host-01": {
            "key": key, "tenant_id": TENANT,
            "case_id": CASE, "actor_id": ACTOR,
        }
    })


def test_registry_maps_sensor_to_one_server_side_scope(monkeypatch):
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_SENSOR_KEYS", registry())
    value = _sensor_registry()
    assert set(value) == {"host-01"}
    assert value["host-01"]["tenant_id"] == TENANT
    assert value["host-01"]["case_id"] == CASE


def test_registry_rejects_missing_or_extra_scope_fields(monkeypatch):
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_SENSOR_KEYS", json.dumps({
        "host-01": {"key": "ab" * 32, "tenant_id": TENANT, "case_id": CASE,
                   "actor_id": ACTOR, "role": "owner"}
    }))
    try:
        _sensor_registry()
        assert False, "invalid enrollment must fail closed"
    except Exception as exc:
        assert "invalid" in str(exc).lower()


def test_native_ingest_rejects_unknown_sensor_before_database_access(monkeypatch):
    now = int(time.time())
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_SENSOR_KEYS", registry())
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS", "1")
    response = app_client().post(
        "/api/firstlight/native-sensors/events",
        content=b"{}",
        headers={"Content-Type": "application/json", "X-FIRSTLIGHT-Agent": "unknown", "X-FIRSTLIGHT-Timestamp": str(now),
                 "X-FIRSTLIGHT-Nonce": "a" * 32, "X-FIRSTLIGHT-Signature": "b" * 64},
    )
    assert response.status_code == 401


def test_native_ingest_rejects_bad_signature_before_database_access(monkeypatch):
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_SENSOR_KEYS", registry())
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS", "1")
    now = int(time.time())
    payload = {
        "protocol": "firstlight.sensor.v1", "agent_id": "host-01",
        "events": [{
            "schema": "satark.native-event.v1", "event_id": "c" * 64,
            "observed_at_unix": now, "source": "/var/log/auth.log",
            "event_type": "auth_failed", "severity": "medium",
            "raw_sha256": "d" * 64, "collector": "satark-native-linux",
            "evidence_class": "observed_local_source",
        }],
    }
    response = app_client().post(
        "/api/firstlight/native-sensors/events",
        content=json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(),
        headers={"Content-Type": "application/json", "X-FIRSTLIGHT-Agent": "host-01", "X-FIRSTLIGHT-Timestamp": str(now),
                 "X-FIRSTLIGHT-Nonce": "e" * 32, "X-FIRSTLIGHT-Signature": "f" * 64},
    )
    assert response.status_code == 401


def test_native_ingest_requires_https_outside_test_override(monkeypatch):
    monkeypatch.delenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS", raising=False)
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_SENSOR_KEYS", registry())
    response = app_client().post("/api/firstlight/native-sensors/events", content=b"{}")
    assert response.status_code == 400
