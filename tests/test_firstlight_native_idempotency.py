"""Database-enforced idempotency and consistency for native sensor ingestion."""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

import firstlight_native_api as native_api
import satark_backend as backend
from firstlight_api import app
from firstlight_native_protocol import create_signed_batch
from satark_native_sensor import event_record, stable_event_id

PASSWORD = "Correct-Horse-Battery-42"
EVENTS_URL = "/api/firstlight/native-sensors/events"
USES_POSTGRES = bool(os.getenv("SATARK_TEST_POSTGRES_URL"))


def origin():
    return {"Origin": "http://testserver"}


@pytest.fixture()
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("SATARK_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEY", Fernet.generate_key().decode())
    monkeypatch.setenv("FIRSTLIGHT_NATIVE_ALLOW_HTTP_FOR_TESTS", "1")
    pg_url = os.getenv("SATARK_TEST_POSTGRES_URL")
    if pg_url:
        engine = create_engine(pg_url, pool_pre_ping=True)
    else:
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    admin_engine = engine
    backend.SessionLocal.configure(bind=engine)
    backend.Base.metadata.drop_all(engine)
    if pg_url:
        # PostgreSQL acceptance runs the real migrations (RLS, functions, grants).
        from alembic import command
        from alembic.config import Config
        with engine.begin() as connection:
            connection.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
        monkeypatch.setenv("SATARK_DATABASE_URL", pg_url)
        command.upgrade(Config(str(Path(__file__).resolve().parents[1] / "alembic.ini")), "head")
        from sqlalchemy.engine import make_url
        from scripts.harden_postgres_roles import harden_postgres_roles
        with engine.begin() as connection:
            connection.exec_driver_sql("""
                DO $body$
                BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'satark_runtime') THEN
                        CREATE ROLE satark_runtime LOGIN PASSWORD 'satark-runtime-test-password';
                    ELSE
                        ALTER ROLE satark_runtime LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'satark-runtime-test-password';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'satark_backup') THEN
                        CREATE ROLE satark_backup LOGIN NOINHERIT NOSUPERUSER NOCREATEDB
                            NOCREATEROLE NOREPLICATION BYPASSRLS PASSWORD 'satark-backup-test-password';
                    ELSE
                        ALTER ROLE satark_backup LOGIN NOINHERIT NOSUPERUSER NOCREATEDB
                            NOCREATEROLE NOREPLICATION BYPASSRLS PASSWORD 'satark-backup-test-password';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'satark_rls_definer') THEN
                        CREATE ROLE satark_rls_definer NOLOGIN NOSUPERUSER NOBYPASSRLS;
                    END IF;
                END
                $body$
            """)
        monkeypatch.setenv("SATARK_WORKER_DB_PASSWORD", "satark-worker-test-password-long-enough")
        harden_postgres_roles(pg_url)
        app_url = make_url(pg_url).set(username="satark_runtime", password="satark-runtime-test-password")
        admin_engine = engine
        engine = create_engine(app_url, pool_pre_ping=True)
    else:
        backend.Base.metadata.create_all(engine)
    backend.SessionLocal.configure(bind=engine)
    monkeypatch.setattr(backend, "engine", engine)
    clients: list[TestClient] = []

    def user(email: str) -> TestClient:
        c = TestClient(app, base_url="http://testserver")
        c.__enter__()
        clients.append(c)
        assert c.post("/api/auth/signup", json={"email": email, "password": PASSWORD}, headers=origin()).status_code == 201
        return c

    class Env:
        pass

    e = Env()
    e.user, e.engine, e.evidence_dir = user, admin_engine, tmp_path / "evidence"

    def enroll(c, tenant, case, name="sensor-a"):
        r = c.post("/api/firstlight/native-sensors/enrollments",
                   json={"tenant_id": tenant, "case_id": case, "name": name}, headers=origin())
        assert r.status_code == 201, r.text
        return r.json()["sensor_id"], bytes.fromhex(r.json()["sensor_key"])

    def workspace(c, name):
        tenant = c.post("/api/workspaces", json={"name": name}, headers=origin()).json()["id"]
        case = c.post("/api/cases", json={"tenant_id": tenant, "title": f"{name} case"}, headers=origin()).json()["case"]["id"]
        return tenant, case

    e.enroll, e.workspace = enroll, workspace
    yield e
    for c in clients:
        c.__exit__(None, None, None)
    engine.dispose()
    backend.Base.metadata.drop_all(admin_engine)
    admin_engine.dispose()


def post(client, sensor_id, key, events):
    body, headers = create_signed_batch(sensor_id, events, key)
    return client.post(EVENTS_URL, content=body, headers=headers)


def line_event(raw=b"Failed password for root from 203.0.113.9 port 22", cursor="1:2:0", observed=None):
    return event_record("/var/log/auth.log", "auth_failed", raw, observed or int(time.time()), cursor=cursor)


def counts(engine):
    with Session(engine) as db:  # engine is the administrative connection
        return (db.scalar(select(func.count()).select_from(backend.Evidence)),
                db.scalar(select(func.count()).select_from(backend.NativeEvent)))


def stored_files(directory: Path) -> int:
    return sum(1 for p in directory.rglob("*") if p.is_file()) if directory.exists() else 0


def test_identical_event_sent_twice_is_one_evidence_row(env):
    c = env.user("a@example.test")
    tenant, case = env.workspace(c, "A")
    sensor, key = env.enroll(c, tenant, case)
    event = line_event()
    first = post(c, sensor, key, [event])
    second = post(c, sensor, key, [event])
    assert first.status_code == second.status_code == 202
    assert (first.json()["persisted"], first.json()["duplicates"]) == (1, 0)
    assert (second.json()["persisted"], second.json()["duplicates"]) == (0, 1)
    assert counts(env.engine) == (1, 1)
    assert stored_files(env.evidence_dir) == 1


def test_same_event_id_with_changed_content_is_rejected(env):
    c = env.user("a@example.test")
    tenant, case = env.workspace(c, "A")
    sensor, key = env.enroll(c, tenant, case)
    event = line_event()
    assert post(c, sensor, key, [event]).status_code == 202
    tampered = dict(event, raw_excerpt="Accepted password for root from 198.51.100.7")
    assert post(c, sensor, key, [tampered]).status_code == 409
    assert counts(env.engine) == (1, 1)


def test_same_record_from_two_sensors_in_one_case_is_two_events(env):
    c = env.user("a@example.test")
    tenant, case = env.workspace(c, "A")
    (s1, k1), (s2, k2) = env.enroll(c, tenant, case, "one"), env.enroll(c, tenant, case, "two")
    event = line_event()
    assert post(c, s1, k1, [event]).json()["persisted"] == 1
    assert post(c, s2, k2, [event]).json()["persisted"] == 1
    assert counts(env.engine) == (2, 2)


def test_same_event_id_in_two_tenants_does_not_collide(env):
    a, b = env.user("a@example.test"), env.user("b@example.test")
    ta, ca = env.workspace(a, "A")
    tb, cb = env.workspace(b, "B")
    (sa, ka), (sb, kb) = env.enroll(a, ta, ca), env.enroll(b, tb, cb)
    event = line_event()
    assert post(a, sa, ka, [event]).json()["persisted"] == 1
    assert post(b, sb, kb, [event]).json()["persisted"] == 1
    assert counts(env.engine) == (2, 2)


def test_identical_log_lines_at_different_offsets_are_distinct_events(env):
    first = line_event(cursor="1:2:0")
    second = line_event(cursor="1:2:57")
    assert first["event_id"] != second["event_id"]
    assert stable_event_id("s", "c", "d" * 64) != stable_event_id("s2", "c", "d" * 64)
    assert stable_event_id("s", "c", "d" * 64) != stable_event_id("s", "c2", "d" * 64)


def test_database_failure_after_object_write_leaves_no_orphan_and_retry_succeeds(env, monkeypatch):
    c = env.user("a@example.test")
    tenant, case = env.workspace(c, "A")
    sensor, key = env.enroll(c, tenant, case)
    event = line_event()
    real_audit = native_api.audit

    def boom(*args, **kwargs):
        raise RuntimeError("simulated database failure after object write")

    monkeypatch.setattr(native_api, "audit", boom)
    with pytest.raises(RuntimeError):
        post(TestClient(app, base_url="http://testserver", raise_server_exceptions=True), sensor, key, [event])
    assert counts(env.engine) == (0, 0)
    assert stored_files(env.evidence_dir) == 0
    monkeypatch.setattr(native_api, "audit", real_audit)
    retry = post(c, sensor, key, [event])
    assert retry.status_code == 202 and retry.json()["persisted"] == 1
    assert counts(env.engine) == (1, 1)


@pytest.mark.skipif(not USES_POSTGRES, reason="needs real concurrent PostgreSQL sessions")
def test_simultaneous_uploads_of_the_same_event_persist_once(env):
    c = env.user("a@example.test")
    tenant, case = env.workspace(c, "A")
    sensor, key = env.enroll(c, tenant, case)
    event = line_event()
    results: list = []
    barrier = threading.Barrier(6)

    def worker():
        client = TestClient(app, base_url="http://testserver")
        barrier.wait()
        results.append(post(client, sensor, key, [event]))

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [r.status_code for r in results] == [202] * 6, [r.text for r in results]
    assert sum(r.json()["persisted"] for r in results) == 1
    assert sum(r.json()["duplicates"] for r in results) == 5
    assert counts(env.engine) == (1, 1)
    assert stored_files(env.evidence_dir) == 1


def test_reconciliation_removes_only_old_unreferenced_objects(env):
    from scripts.reconcile_evidence_objects import reconcile

    c = env.user("a@example.test")
    tenant, case = env.workspace(c, "A")
    sensor, key = env.enroll(c, tenant, case)
    assert post(c, sensor, key, [line_event()]).status_code == 202
    case_dir = next(p for p in env.evidence_dir.rglob("*") if p.is_dir() and p.name == case)
    orphan = case_dir / "11111111-1111-4111-8111-111111111111"
    orphan.write_bytes(b"left behind by a crash")
    partial = case_dir / "22222222-2222-4222-8222-222222222222.part"
    partial.write_bytes(b"torn write")
    with Session(env.engine) as db:
        recent = reconcile(db, env.evidence_dir, grace_seconds=3600)
        assert recent["orphan_objects"] == [] and recent["skipped_recent"] == 1
        later = time.time() + 7200
        dry = reconcile(db, env.evidence_dir, grace_seconds=3600, now=later)
        assert dry["orphan_objects"] == [str(orphan)] and orphan.exists()
        done = reconcile(db, env.evidence_dir, grace_seconds=3600, delete_orphans=True, now=later)
        assert done["deleted"] == [str(orphan)] and not orphan.exists() and not partial.exists()
        assert done["referenced_but_missing"] == []
    assert stored_files(env.evidence_dir) == 1  # the committed evidence object survives
