from __future__ import annotations

import json
import time
from types import SimpleNamespace

from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient

from firstlight_native_api import _sensor_cipher, _set_one_time_secret_headers, router
from satark_backend import db_session


TENANT = "11111111-1111-4111-8111-111111111111"
CASE = "22222222-2222-4222-8222-222222222222"
ACTOR = "33333333-3333-4333-8333-333333333333"
SENSOR = "44444444-4444-4444-8444-444444444444"


class FakeDB:
    def __init__(self, sensor=None):
        self.sensor = sensor
        self.bind = None

    def get(self, model, sensor_id):
        return self.sensor if sensor_id == SENSOR else None


def app_client(db):
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[db_session] = lambda: db
    return TestClient(app)


def make_sensor(key: bytes):
    return SimpleNamespace(
        id=SENSOR, tenant_id=TENANT, case_id=CASE, actor_id=ACTOR,
        status="active", revoked_at=None,
        key_encrypted=_sensor_cipher().encrypt(key).decode("ascii"),
    )


def test_sensor_cipher_requires_a_stable_encryption_key(monkeypatch):
    monkeypatch.delenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", raising=False)
    try:
        _sensor_cipher()
        assert False, "missing encryption key must fail closed"
    except Exception as exc:
        assert "not configured" in str(exc).lower()


def test_sensor_cipher_keyring_decrypts_previous_key_and_encrypts_with_active_key(monkeypatch):
    active = Fernet.generate_key()
    previous = Fernet.generate_key()
    old_token = Fernet(previous).encrypt(b"sensor-secret")
    monkeypatch.setenv(
        "FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS",
        f"{active.decode()},{previous.decode()}",
    )
    monkeypatch.delenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", raising=False)
    cipher = _sensor_cipher()
    assert cipher.decrypt(old_token) == b"sensor-secret"
    rotated = cipher.encrypt(b"new-sensor-secret")
    assert Fernet(active).decrypt(rotated) == b"new-sensor-secret"


def test_one_time_secret_response_headers_are_never_cacheable():
    from fastapi import Response

    response = Response()
    _set_one_time_secret_headers(response)
    assert "no-store" in response.headers["cache-control"]
    assert "no-cache" in response.headers["cache-control"]
    assert response.headers["pragma"] == "no-cache"
    assert response.headers["expires"] == "0"


def test_sensor_cipher_rejects_invalid_fernet_key(monkeypatch):
    monkeypatch.setenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", "not-a-fernet-key")
    try:
        _sensor_cipher()
        assert False, "invalid encryption key must fail closed"
    except Exception as exc:
        assert "invalid" in str(exc).lower()


def test_native_ingest_rejects_unknown_sensor_before_body_processing(monkeypatch):
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS", "1")
    monkeypatch.setenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", Fernet.generate_key().decode())
    response = app_client(FakeDB()).post(
        "/api/firstlight/native-sensors/events",
        content=b"{}",
        headers={
            "Content-Type": "application/json",
            "X-FIRSTLIGHT-Agent": SENSOR,
            "X-FIRSTLIGHT-Timestamp": str(int(time.time())),
            "X-FIRSTLIGHT-Nonce": "a" * 32,
            "X-FIRSTLIGHT-Signature": "b" * 64,
        },
    )
    assert response.status_code == 401


def test_native_ingest_rejects_bad_signature_for_enrolled_sensor(monkeypatch):
    encryption_key = Fernet.generate_key()
    monkeypatch.setenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", encryption_key.decode())
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS", "1")
    sensor_key = b"s" * 32
    sensor = make_sensor(sensor_key)
    now = int(time.time())
    payload = {
        "protocol": "firstlight.sensor.v1", "agent_id": SENSOR,
        "events": [{
            "schema": "satark.native-event.v1", "event_id": "c" * 64,
            "observed_at_unix": now, "source": "/var/log/auth.log",
            "event_type": "auth_failed", "severity": "medium",
            "raw_sha256": "d" * 64, "collector": "satark-native-linux",
            "evidence_class": "observed_local_source",
        }],
    }
    response = app_client(FakeDB(sensor)).post(
        "/api/firstlight/native-sensors/events",
        content=json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(),
        headers={
            "Content-Type": "application/json", "X-FIRSTLIGHT-Agent": SENSOR,
            "X-FIRSTLIGHT-Timestamp": str(now), "X-FIRSTLIGHT-Nonce": "e" * 32,
            "X-FIRSTLIGHT-Signature": "f" * 64,
        },
    )
    assert response.status_code == 401


def test_native_ingest_requires_https_outside_test_override(monkeypatch):
    monkeypatch.delenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS", raising=False)
    response = app_client(FakeDB()).post("/api/firstlight/native-sensors/events", content=b"{}")
    assert response.status_code == 400
