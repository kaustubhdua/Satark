from __future__ import annotations

import os
import uuid
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psycopg

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text, event
from sqlalchemy.exc import DBAPIError
from alembic import command
from alembic.config import Config
from sqlalchemy.orm import sessionmaker
from sqlalchemy.engine import make_url

from scripts.satark_backup import create_backup, restore_backup, verify_backup
from scripts.harden_postgres_roles import harden_postgres_roles

import satark_backend as backend
from firstlight_api import app
from firstlight_investigation_worker import InvestigationJobWorker


@pytest.mark.skipif(not os.getenv("SATARK_TEST_POSTGRES_URL"), reason="PostgreSQL integration URL is not configured")
def test_postgres_signup_tenant_evidence_idempotent_job_and_worker(monkeypatch, tmp_path):
    url = os.environ["SATARK_TEST_POSTGRES_URL"]
    original_engine = backend.engine
    engine = create_engine(url, pool_pre_ping=True)
    backend.SessionLocal.configure(bind=engine)
    backend.Base.metadata.drop_all(engine)
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
    monkeypatch.setenv("SATARK_DATABASE_URL", url)
    monkeypatch.setenv("SATARK_EVIDENCE_DIR", str(tmp_path / "evidence"))
    alembic_config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    command.upgrade(alembic_config, "head")
    with engine.connect() as connection:
        protected = connection.execute(text("""
            SELECT relname, relrowsecurity, relforcerowsecurity
            FROM pg_class
            WHERE relname IN ('satark_tenants', 'satark_memberships', 'satark_cases', 'satark_case_notes',
                'satark_evidence', 'satark_findings', 'satark_reports',
                'satark_audit_events', 'satark_approvals',
                'satark_ingestion_checkpoints', 'satark_investigation_jobs', 'satark_workspace_invitations', 'satark_case_tasks',
                'firstlight_native_sensors', 'firstlight_native_sensor_nonces', 'firstlight_native_events')
        """)).all()
        assert len(protected) == 16
        assert all(row.relrowsecurity and row.relforcerowsecurity for row in protected)
    # Exercise the exact production runtime role, not a superuser SET ROLE.
    # The startup hardener transfers legacy ownership, installs default DML
    # grants, and moves the SECURITY DEFINER function to its NOLOGIN owner.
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
                    CREATE ROLE satark_backup LOGIN NOINHERIT NOSUPERUSER BYPASSRLS PASSWORD 'satark-backup-test-password';
                ELSE
                    ALTER ROLE satark_backup LOGIN NOINHERIT NOSUPERUSER BYPASSRLS PASSWORD 'satark-backup-test-password';
                END IF;
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'satark_rls_definer') THEN
                    CREATE ROLE satark_rls_definer NOLOGIN NOSUPERUSER NOBYPASSRLS;
                ELSE
                    ALTER ROLE satark_rls_definer NOLOGIN NOSUPERUSER NOBYPASSRLS;
                END IF;
            END
            $body$
        """)
        connection.exec_driver_sql("GRANT satark_runtime TO satark_backup")
    worker_password = "satark-worker-test-password-long-enough"
    monkeypatch.setenv("SATARK_WORKER_DB_PASSWORD", worker_password)
    harden_postgres_roles(url)

    app_url = make_url(url).set(username="satark_runtime", password="satark-runtime-test-password")
    worker_url = make_url(url).set(username="satark_worker", password=worker_password)
    app_engine = create_engine(app_url, pool_pre_ping=True)
    worker_engine = create_engine(worker_url, pool_pre_ping=True)
    backend.SessionLocal.configure(bind=app_engine)
    monkeypatch.setattr(backend, "engine", app_engine)
    monkeypatch.setattr(backend, "DB_URL", app_url.render_as_string(hide_password=False))
    try:
        with TestClient(app, base_url="http://testserver") as client:
            readiness = client.get("/api/health/storage")
            assert readiness.status_code == 200, readiness.text
            assert readiness.json()["schema_revision"] == "20261208_0014"
            assert readiness.json()["tenant_rls"] is True
            with app_engine.connect() as connection:
                function_security = connection.execute(text("""
                    SELECT pg_get_userbyid(proowner), proconfig
                    FROM pg_proc
                    WHERE oid = to_regprocedure('public.satark_has_tenant_access(character varying)')
                """)).one()
                assert function_security[0] == "satark_rls_definer"
                assert "search_path=pg_catalog, public, pg_temp" in (function_security[1] or [])
            headers = {"Origin": "http://testserver"}
            signup = client.post("/api/auth/signup", json={
                "email": "postgres@example.test", "password": "Correct-Horse-Battery-42"
            }, headers=headers)
            assert signup.status_code == 201, signup.text
            user_id = signup.json()["user"]["id"]
            workspace = client.post("/api/workspaces", json={"name": "PostgreSQL IR"}, headers=headers)
            assert workspace.status_code == 201, workspace.text
            tenant_id = workspace.json()["id"]
            case = client.post("/api/cases", json={
                "tenant_id": tenant_id, "title": "Synthetic unfamiliar login", "severity": "high"
            }, headers=headers)
            assert case.status_code == 201, case.text
            case_id = case.json()["case"]["id"]
            task = client.post("/api/tasks", json={
                "tenant_id": tenant_id, "case_id": case_id, "title": "Verify PostgreSQL task RLS",
                "priority": "high", "due_at": "2026-12-04T10:30:00Z",
            }, headers=headers)
            assert task.status_code == 201, task.text
            task_id = task.json()["task"]["id"]
            assert client.get("/api/tasks", params={"tenant_id": tenant_id, "case_id": case_id}).json()["tasks"][0]["id"] == task_id

            monkeypatch.setenv("SATARK_SMTP_HOST", "smtp.example.test")
            monkeypatch.setenv("SATARK_SMTP_FROM", "security@example.test")
            monkeypatch.setenv("SATARK_PUBLIC_BASE_URL", "https://satark.example")
            invitation_email = {}
            monkeypatch.setattr(
                backend, "send_workspace_invitation_email",
                lambda recipient, url, role: invitation_email.update({"recipient": recipient, "url": url, "role": role}),
            )
            invitation = client.post("/api/workspaces/invitations", json={
                "tenant_id": tenant_id, "email": "postgres-invitee@example.test", "role": "viewer",
            }, headers=headers)
            assert invitation.status_code == 201, invitation.text
            invitation_token = invitation_email["url"].split("token=", 1)[1]
            invitee = TestClient(app, base_url="http://testserver")
            invitee_signup = invitee.post("/api/auth/signup", json={
                "email": "postgres-invitee@example.test", "password": "Correct-Horse-Battery-42",
            }, headers=headers)
            assert invitee_signup.status_code == 201, invitee_signup.text
            invitee_id = invitee_signup.json()["user"]["id"]
            invitation_accept = invitee.post(
                "/api/workspaces/invitations/accept", json={"token": invitation_token}, headers=headers,
            )
            assert invitation_accept.status_code == 200, invitation_accept.text
            assert invitee.get("/api/workspaces").json()["workspaces"][0]["role"] == "viewer"
            visible_members = client.get("/api/workspaces/members", params={"tenant_id": tenant_id})
            assert visible_members.status_code == 200, visible_members.text
            assert len(visible_members.json()["members"]) == 2

            owner_db = backend.SessionLocal()
            backend.set_rls_user_context(owner_db, user_id)
            owner_user = owner_db.get(backend.User, user_id)
            backend.require_membership(owner_db, owner_user, tenant_id, {"owner"})
            invitee_membership = owner_db.scalar(select(backend.Membership).where(
                backend.Membership.tenant_id == tenant_id,
                backend.Membership.user_id == invitee_id,
            ))
            assert invitee_membership is not None and invitee_membership.role == "viewer"
            owner_db.close()
            invitee_db = backend.SessionLocal()
            backend.set_rls_user_context(invitee_db, invitee_id)
            visible_owner_membership = invitee_db.scalar(select(backend.Membership).where(
                backend.Membership.tenant_id == tenant_id,
                backend.Membership.user_id == user_id,
            ))
            # Direct table reads expose only the caller's own membership.
            # The authorized members API separately returns co-members after
            # checking tenant membership; raw SQL must not widen that access.
            assert visible_owner_membership is None
            invitee_db.close()

            evidence = client.post("/api/evidence", data={
                "tenant_id": tenant_id, "case_id": case_id, "source_label": "test sensor",
                "event_kind": "authentication", "observed_at": "2026-11-09T12:00:00+00:00",
                "summary": "Successful login from a new source",
            }, files={"file": ("event.txt", b"successful login from a new source", "text/plain")}, headers=headers)
            assert evidence.status_code == 201, evidence.text
            evidence_id = evidence.json()["evidence"]["id"]
            verified = client.get(f"/api/evidence/{evidence_id}/verify", params={"tenant_id": tenant_id})
            assert verified.status_code == 200
            assert verified.json()["matched"] is True

            payload = {"tenant_id": tenant_id, "case_id": case_id, "idempotency_key": "postgres-job-0001"}
            first = client.post("/api/firstlight/jobs", json=payload, headers=headers)
            second = client.post("/api/firstlight/jobs", json=payload, headers=headers)
            assert first.status_code == 202, first.text
            assert second.status_code == 202, second.text
            job_id = first.json()["job"]["id"]
            assert second.json()["job"]["id"] == job_id

            # The queue worker must use its own PostgreSQL identity. The API's
            # runtime role cannot set a custom GUC to acquire queue-wide access.
            backend.SessionLocal.configure(bind=worker_engine)
            result = InvestigationJobWorker().run_once()
            backend.SessionLocal.configure(bind=app_engine)
            assert result["status"] == "succeeded"
            assert result["job_id"] == job_id
            status = client.get("/api/firstlight/jobs", params={"tenant_id": tenant_id, "job_id": job_id})
            assert status.status_code == 200
            assert status.json()["job"]["status"] == "succeeded"
            assert len(status.json()["job"]["result_sha256"]) == 64
            db = backend.SessionLocal()
            backend.set_rls_user_context(db, user_id)
            findings = db.scalars(select(backend.Finding).where(
                backend.Finding.tenant_id == tenant_id, backend.Finding.case_id == case_id
            )).all()
            assert len(findings) == 1
            assert evidence_id in findings[0].evidence_refs

            audit_event = db.scalar(select(backend.AuditEvent).where(
                backend.AuditEvent.tenant_id == tenant_id
            ).limit(1))
            assert audit_event is not None
            with pytest.raises(DBAPIError, match="append-only"):
                db.execute(text(
                    "UPDATE satark_audit_events SET event_type = 'tampered' WHERE id = :event_id"
                ), {"event_id": audit_event.id})
                db.commit()
            db.rollback()
            with pytest.raises(DBAPIError, match="append-only"):
                db.execute(text(
                    "DELETE FROM satark_audit_events WHERE id = :event_id"
                ), {"event_id": audit_event.id})
                db.commit()
            db.rollback()
            db.close()

            # A different account and tenant must remain invisible even when
            # application code issues an unscoped SQL query.
            outsider = TestClient(app, base_url="http://testserver")
            outsider_signup = outsider.post("/api/auth/signup", json={
                "email": "postgres-outsider@example.test", "password": "Correct-Horse-Battery-42"
            }, headers=headers)
            assert outsider_signup.status_code == 201
            outsider_workspace = outsider.post("/api/workspaces", json={"name": "Other Tenant"}, headers=headers)
            assert outsider_workspace.status_code == 201
            outsider_tenant_id = outsider_workspace.json()["id"]
            outsider_case = outsider.post("/api/cases", json={
                "tenant_id": outsider_tenant_id, "title": "Other tenant queued case", "severity": "medium",
            }, headers=headers)
            assert outsider_case.status_code == 201, outsider_case.text
            outsider_job = outsider.post("/api/firstlight/jobs", json={
                "tenant_id": outsider_tenant_id, "case_id": outsider_case.json()["case"]["id"],
                "idempotency_key": "postgres-outsider-job-0001",
            }, headers=headers)
            assert outsider_job.status_code == 202, outsider_job.text
            db = backend.SessionLocal()
            backend.set_rls_user_context(db, user_id)
            assert db.scalar(select(backend.Case).where(
                backend.Case.tenant_id == outsider_tenant_id
            )) is None
            visible_memberships = db.scalars(select(backend.Membership).where(
                backend.Membership.tenant_id == tenant_id
            )).all()
            # The table policy is deliberately self-only, even inside a tenant.
            # Co-member enumeration is available only through the authorized API.
            assert {row.user_id for row in visible_memberships} == {user_id}

            # The legacy worker GUC is now inert: the API runtime role cannot
            # use it to enumerate another tenant's investigation jobs.
            db.execute(text("SELECT set_config('satark.worker', 'on', true)"))
            visible_jobs = db.scalars(select(backend.InvestigationJob)).all()
            assert visible_jobs and all(row.tenant_id == tenant_id for row in visible_jobs)
            with pytest.raises(Exception, match="dedicated satark_worker"):
                backend.set_rls_worker_context(db)
            db.rollback()
            db.close()

            # The dedicated worker can see queue rows across tenants, but it
            # cannot read authentication records or bypass tenant-scoped case data.
            backend.SessionLocal.configure(bind=worker_engine)
            worker_db = backend.SessionLocal()
            backend.set_rls_worker_context(worker_db)
            queued_jobs = worker_db.scalars(select(backend.InvestigationJob)).all()
            assert {row.tenant_id for row in queued_jobs} >= {tenant_id, outsider_tenant_id}
            assert worker_db.scalars(select(backend.Case)).all() == []
            backend.set_rls_user_context(worker_db, user_id)
            visible_worker_cases = worker_db.scalars(select(backend.Case)).all()
            assert visible_worker_cases and all(row.tenant_id == tenant_id for row in visible_worker_cases)
            assert worker_db.scalar(select(backend.Case).where(
                backend.Case.id == outsider_case.json()["case"]["id"]
            )) is None
            with pytest.raises(DBAPIError):
                worker_db.execute(text("SELECT id FROM satark_users")).all()
            worker_db.rollback()
            worker_db.close()
            backend.SessionLocal.configure(bind=app_engine)

            db = backend.SessionLocal()
            backend.set_rls_user_context(db, user_id)
            db.add(backend.Case(
                tenant_id=outsider_tenant_id, title="RLS write attempt",
                created_by=user_id,
            ))
            with pytest.raises(DBAPIError):
                db.flush()
            db.rollback()
            db.close()
            outsider.close()
            invitee.close()

            # Exercise a real PostgreSQL dump/restore and verify absolute evidence
            # object keys are rebased to the restored private volume.
            backup_archive = tmp_path / "postgres-backup.tar.gz"
            backup_manifest = create_backup(backup_archive, url, tmp_path / "evidence")
            assert backup_manifest["database_engine"] == "postgresql"
            assert verify_backup(backup_archive)["format"] == "satark-backup-v1"
            target_name = "satark_restore_" + uuid.uuid4().hex[:12]
            admin_url = make_url(url).set(drivername="postgresql", database="postgres")
            target_url = make_url(url).set(database=target_name).render_as_string(hide_password=False)
            target_engine = None
            try:
                with psycopg.connect(host=admin_url.host, port=admin_url.port, dbname=admin_url.database, user=admin_url.username, password=admin_url.password, autocommit=True) as admin:
                    admin.execute(f'CREATE DATABASE "{target_name}"')
                restored_evidence = tmp_path / "restored-postgres-evidence"
                restored_manifest = restore_backup(backup_archive, target_url, restored_evidence)
                assert restored_manifest["evidence_objects_rebased"] >= 1
                harden_postgres_roles(target_url)
                target_engine = create_engine(target_url, pool_pre_ping=True)
                with target_engine.connect() as connection:
                    object_keys = connection.execute(text(
                        "SELECT object_key FROM satark_evidence"
                    )).scalars().all()
                assert object_keys
                assert all(Path(key).is_file() for key in object_keys)
                assert all(restored_evidence.resolve() in Path(key).resolve().parents for key in object_keys)
            finally:
                if target_engine is not None:
                    target_engine.dispose()
                with psycopg.connect(host=admin_url.host, port=admin_url.port, dbname=admin_url.database, user=admin_url.username, password=admin_url.password, autocommit=True) as admin:
                    admin.execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s AND pid <> pg_backend_pid()",
                        (target_name,),
                    )
                    admin.execute(f'DROP DATABASE IF EXISTS "{target_name}"')
    finally:
        worker_engine.dispose()
        app_engine.dispose()
        backend.SessionLocal.configure(bind=original_engine)
        engine.dispose()
        # TestClient/worker teardown can leave an idle PostgreSQL session
        # holding a relation lock. This database is dedicated to this CI job;
        # terminate its remaining sessions before dropping the test schema.
        admin_url = make_url(url).set(drivername="postgresql", database="postgres")
        test_database = make_url(url).database
        with psycopg.connect(host=admin_url.host, port=admin_url.port, dbname=admin_url.database, user=admin_url.username, password=admin_url.password, autocommit=True) as admin:
            admin.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname = %s AND pid <> pg_backend_pid()",
                (test_database,),
            )
        cleanup_engine = create_engine(
            url,
            pool_pre_ping=True,
            connect_args={"options": "-c lock_timeout=5s -c statement_timeout=30s"},
        )
        try:
            backend.Base.metadata.drop_all(cleanup_engine)
            with cleanup_engine.begin() as connection:
                connection.exec_driver_sql("DROP TABLE IF EXISTS alembic_version")
        finally:
            cleanup_engine.dispose()
