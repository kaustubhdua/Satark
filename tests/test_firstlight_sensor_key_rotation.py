from __future__ import annotations

import hashlib
import uuid

import pytest
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from satark_backend import NativeSensor
from scripts import rotate_firstlight_sensor_keys as rotation


def make_database(tmp_path, token: bytes) -> tuple[str, str]:
    database_url = f"sqlite:///{tmp_path / 'sensor-key-rotation.db'}"
    engine = create_engine(database_url)
    NativeSensor.__table__.create(engine)
    sensor_id = str(uuid.uuid4())
    secret = b"sensor-credential-fixture"
    with Session(engine) as db:
        db.add(NativeSensor(
            id=sensor_id,
            tenant_id=str(uuid.uuid4()),
            case_id=str(uuid.uuid4()),
            actor_id=str(uuid.uuid4()),
            name="rotation-fixture",
            key_encrypted=token.decode("ascii"),
            key_fingerprint=hashlib.sha256(secret).hexdigest(),
            created_by=str(uuid.uuid4()),
        ))
        db.commit()
    engine.dispose()
    return database_url, sensor_id


def read_token(database_url: str, sensor_id: str) -> bytes:
    engine = create_engine(database_url)
    try:
        with Session(engine) as db:
            row = db.scalar(select(NativeSensor).where(NativeSensor.id == sensor_id))
            assert row is not None
            return row.key_encrypted.encode("ascii")
    finally:
        engine.dispose()


def test_rotation_dry_run_apply_and_repeat_are_recoverable(tmp_path, monkeypatch):
    previous = Fernet.generate_key()
    active = Fernet.generate_key()
    original = Fernet(previous).encrypt(b"sensor-credential-fixture")
    database_url, sensor_id = make_database(tmp_path, original)
    keyring = MultiFernet([Fernet(active), Fernet(previous)])
    monkeypatch.setattr(rotation, "configured_keyring", lambda: (keyring, Fernet(active)))

    assert rotation.rotate(database_url, apply=False) == (1, 0)
    assert read_token(database_url, sensor_id) == original

    assert rotation.rotate(database_url, apply=True) == (1, 0)
    rotated = read_token(database_url, sensor_id)
    assert rotated != original
    assert Fernet(active).decrypt(rotated) == b"sensor-credential-fixture"

    assert rotation.rotate(database_url, apply=True) == (0, 1)
    assert read_token(database_url, sensor_id) == rotated


def test_rotation_fails_closed_when_previous_key_is_not_available(tmp_path, monkeypatch):
    previous = Fernet.generate_key()
    active = Fernet.generate_key()
    unrelated = Fernet.generate_key()
    original = Fernet(previous).encrypt(b"sensor-credential-fixture")
    database_url, sensor_id = make_database(tmp_path, original)
    keyring = MultiFernet([Fernet(active), Fernet(unrelated)])
    monkeypatch.setattr(rotation, "configured_keyring", lambda: (keyring, Fernet(active)))

    with pytest.raises(InvalidToken):
        rotation.rotate(database_url, apply=True)
    assert read_token(database_url, sensor_id) == original
