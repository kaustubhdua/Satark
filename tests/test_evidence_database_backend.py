"""SATARK_EVIDENCE_BACKEND=database: evidence bytes live in PostgreSQL/SQLite beside their row (serverless hosts)."""
from __future__ import annotations

import hashlib

import pytest
from sqlalchemy import select

import satark_backend as backend
from tests.test_satark_isolation_and_uploads import make_client, new_tenant_with_case, origin, upload  # noqa: F401


@pytest.fixture(autouse=True)
def database_backend(monkeypatch, tmp_path):
    monkeypatch.setenv("SATARK_EVIDENCE_BACKEND", "database")
    monkeypatch.setenv("SATARK_EVIDENCE_DIR", str(tmp_path / "must-stay-empty"))
    yield tmp_path / "must-stay-empty"


def test_upload_download_and_verify_use_the_database(make_client, database_backend):
    alice = make_client("alice-db@example.test")
    tenant, case = new_tenant_with_case(alice, "DB")
    payload = b"evidence kept in the database"
    created = upload(alice, tenant, case, payload=payload)
    assert created.status_code == 201, created.text
    evidence_id = created.json()["evidence"]["id"]
    with backend.SessionLocal() as db:
        row = db.get(backend.Evidence, evidence_id)
        assert row.object_key == "db:" + evidence_id
        stored = db.scalar(select(backend.EvidenceContent).where(backend.EvidenceContent.evidence_id == evidence_id))
        assert bytes(stored.content) == payload and stored.tenant_id == tenant
    download = alice.get(f"/api/evidence/{evidence_id}/download", params={"tenant_id": tenant})
    assert download.status_code == 200 and download.content == payload
    verify = alice.get(f"/api/evidence/{evidence_id}/verify", params={"tenant_id": tenant})
    assert verify.status_code == 200 and verify.json()["matched"] is True
    assert not database_backend.exists() or not any(database_backend.rglob("*")), "nothing is written to disk"


def test_other_tenants_cannot_read_database_evidence(make_client):
    alice, mallory = make_client("alice-db2@example.test"), make_client("mallory-db2@example.test")
    tenant_a, case_a = new_tenant_with_case(alice, "A")
    tenant_b, _ = new_tenant_with_case(mallory, "B")
    evidence_id = upload(alice, tenant_a, case_a).json()["evidence"]["id"]
    assert mallory.get(f"/api/evidence/{evidence_id}/download", params={"tenant_id": tenant_a}).status_code in {403, 404}
    assert mallory.get(f"/api/evidence/{evidence_id}/download", params={"tenant_id": tenant_b}).status_code == 404


def test_record_import_and_duplicate_upload_with_database_backend(make_client):
    alice = make_client("alice-db3@example.test")
    tenant, case = new_tenant_with_case(alice, "R")
    record = alice.post("/api/evidence/records", json={
        "tenant_id": tenant, "case_id": case, "source_label": "sensor", "event_kind": "auth_failed",
        "summary": "Failed password for root", "observed_at": "2026-12-21T10:00:00Z", "metadata": {"host": "web01"}},
        headers=origin())
    assert record.status_code == 201, record.text
    evidence_id = record.json()["evidence"]["id"]
    body = alice.get(f"/api/evidence/{evidence_id}/download", params={"tenant_id": tenant}).content
    assert body == b'{"host":"web01"}'
    first = upload(alice, tenant, case, payload=b"same bytes")
    second = upload(alice, tenant, case, payload=b"same bytes")
    assert first.status_code == 201 and second.status_code == 409
    with backend.SessionLocal() as db:
        digest = hashlib.sha256(b"same bytes").hexdigest()
        rows = db.scalars(select(backend.Evidence).where(backend.Evidence.source_sha256 == digest)).all()
        contents = db.scalars(select(backend.EvidenceContent).where(backend.EvidenceContent.evidence_id.in_([r.id for r in rows]))).all()
        assert len(rows) == 1 and len(contents) == 1, "the rejected duplicate left no stored bytes"
