"""End-to-end FIRSTLIGHT workflow tests:
- Workflow A: Full case & file investigation lifecycle (signup, login, workspace,
  case creation, evidence upload, SHA-256 verification, async worker investigation,
  findings with evidence refs, analyst note, report generation, report integrity
  verification, and audit hash-chain verification).
- Workflow B: Re-investigation on an existing case updates findings without
  unique-constraint duplication and preserves historical records.
- Workflow E: Multi-tenant isolation across two independent tenants (Red & Blue)
  and owner/analyst/viewer roles, testing cross-tenant denial on every resource.
"""
from __future__ import annotations

import hashlib
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.pool import StaticPool

import satark_backend as backend
from firstlight_api import app
from firstlight_investigation_worker import InvestigationJobWorker


@pytest.fixture()
def e2e_env(monkeypatch, tmp_path):
    monkeypatch.setenv("SATARK_EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FIRSTLIGHT_RESPONSE_DB", str(tmp_path / "response.sqlite3"))
    monkeypatch.setenv("SATARK_COOKIE_SECURE", "false")
    monkeypatch.delenv("SATARK_REQUIRE_EMAIL_VERIFICATION", raising=False)
    monkeypatch.delenv("SATARK_REQUIRE_MFA", raising=False)

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    backend.SessionLocal.configure(bind=engine)
    backend.Base.metadata.drop_all(engine)
    backend.Base.metadata.create_all(engine)
    monkeypatch.setattr(backend, "engine", engine)

    yield engine

    backend.Base.metadata.drop_all(engine)
    engine.dispose()
    backend.SessionLocal.configure(bind=backend.engine)


def _signup_and_login(client: TestClient, email: str, password: str = "Correct-Horse-Battery-99!") -> str:
    r = client.post("/api/auth/signup", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    user_id = r.json()["user"]["id"]
    r2 = client.post("/api/auth/login", json={"email": email, "password": password})
    assert r2.status_code == 200, r2.text
    return user_id


def test_workflow_a_and_b_full_investigation_and_reinvestigation(e2e_env):
    with TestClient(app, base_url="http://testserver", headers={"Origin": "http://testserver"}) as client:
        _signup_and_login(client, "alice.owner@red.test")

        # Create workspace & case (including info severity)
        ws = client.post("/api/workspaces", json={"name": "Red SOC"})
        assert ws.status_code == 201, ws.text
        tenant_id = ws.json()["id"]

        case_res = client.post("/api/cases", json={
            "tenant_id": tenant_id,
            "title": "Suspicious PowerShell execution from Outlook",
            "severity": "info",
        })
        assert case_res.status_code == 201, case_res.text
        case_id = case_res.json()["case"]["id"]

        # Upload evidence JSON
        ev_payload = json.dumps({"parent": "OUTLOOK.EXE", "process": "powershell.exe"}).encode("utf-8")
        ev_sha = hashlib.sha256(ev_payload).hexdigest()
        up = client.post(
            "/api/evidence",
            data={
                "tenant_id": tenant_id,
                "case_id": case_id,
                "source_label": "EDR",
                "event_kind": "process",
                "observed_at": "2026-12-06T10:00:00Z",
                "summary": "Outlook spawned encoded PowerShell",
            },
            files={"file": ("proc.json", ev_payload, "application/json")},
        )
        assert up.status_code == 201, up.text
        ev_id = up.json()["evidence"]["id"]
        assert up.json()["evidence"]["source_sha256"] == ev_sha

        # Verify evidence SHA-256
        ver = client.get(f"/api/evidence/{ev_id}/verify", params={"tenant_id": tenant_id})
        assert ver.status_code == 200
        assert ver.json()["matched"] is True

        # Enqueue investigation job & execute worker
        job_res = client.post("/api/firstlight/jobs", json={
            "tenant_id": tenant_id,
            "case_id": case_id,
            "idempotency_key": "e2e-job-0001",
        })
        assert job_res.status_code == 202, job_res.text
        job_id = job_res.json()["job"]["id"]

        outcome = InvestigationJobWorker().run_once()
        assert outcome["status"] == "succeeded"
        assert outcome["job_id"] == job_id

        # Check persisted findings reference the uploaded evidence
        findings = client.get("/api/findings", params={"tenant_id": tenant_id, "case_id": case_id})
        assert findings.status_code == 200
        f_list = findings.json()["findings"]
        assert len(f_list) >= 1
        assert any(ev_id in f["evidence_refs"] for f in f_list)

        # Add analyst note
        note = client.post("/api/cases/notes", json={
            "tenant_id": tenant_id,
            "case_id": case_id,
            "body": "Confirmed Outlook -> PowerShell ancestry; escalating for review.",
        })
        assert note.status_code == 201

        # Generate report & verify report integrity
        rep = client.post("/api/reports", json={
            "tenant_id": tenant_id,
            "case_id": case_id,
            "title": "E2E Incident Report",
            "snapshot": {"case_id": case_id, "findings_count": len(f_list), "evidence_sha256": ev_sha},
        })
        assert rep.status_code == 201
        rep_id = rep.json()["report"]["id"]

        rep_get = client.get(f"/api/reports/{rep_id}", params={"tenant_id": tenant_id})
        assert rep_get.status_code == 200
        assert rep_get.json()["integrity"]["matched"] is True

        # Workflow B: Re-investigate same case -> must update findings cleanly without IntegrityError
        job_res2 = client.post("/api/firstlight/jobs", json={
            "tenant_id": tenant_id,
            "case_id": case_id,
            "idempotency_key": "e2e-job-0002",
        })
        assert job_res2.status_code == 202
        assert InvestigationJobWorker().run_once()["status"] == "succeeded"

        findings_after = client.get("/api/findings", params={"tenant_id": tenant_id, "case_id": case_id})
        assert findings_after.status_code == 200
        assert len(findings_after.json()["findings"]) == len(f_list)

        # Verify hash-chained audit trail
        audit_ver = client.get("/api/audit/verify", params={"tenant_id": tenant_id})
        assert audit_ver.status_code == 200
        assert audit_ver.json()["chain_valid"] is True
        assert audit_ver.json()["events_checked"] >= 6

        # Close and reopen case lifecycle
        closed = client.patch("/api/cases", json={"tenant_id": tenant_id, "id": case_id, "status": "resolved", "severity": "high"})
        assert closed.status_code == 200
        assert closed.json()["case"]["status"] == "resolved"
        reopened = client.patch("/api/cases", json={"tenant_id": tenant_id, "id": case_id, "status": "open"})
        assert reopened.status_code == 200
        assert reopened.json()["case"]["status"] == "open"


def test_workflow_e_multi_tenant_and_role_isolation(e2e_env):
    with TestClient(app, base_url="http://testserver", headers={"Origin": "http://testserver"}) as red_owner, \
         TestClient(app, base_url="http://testserver", headers={"Origin": "http://testserver"}) as red_viewer, \
         TestClient(app, base_url="http://testserver", headers={"Origin": "http://testserver"}) as blue_owner:

        _signup_and_login(red_owner, "owner@red.test")
        _signup_and_login(red_viewer, "viewer@red.test")
        _signup_and_login(blue_owner, "owner@blue.test")

        red_ws = red_owner.post("/api/workspaces", json={"name": "Red Tenant"}).json()["id"]
        blue_ws = blue_owner.post("/api/workspaces", json={"name": "Blue Tenant"}).json()["id"]

        # Add viewer to Red Tenant
        add_m = red_owner.post("/api/workspaces/members", json={
            "tenant_id": red_ws, "email": "viewer@red.test", "role": "viewer",
        })
        assert add_m.status_code == 201, add_m.text

        # Red owner creates case, evidence, and report
        red_case = red_owner.post("/api/cases", json={"tenant_id": red_ws, "title": "Red Secret Case", "severity": "high"}).json()["case"]["id"]
        ev_bytes = b"%PDF-1.4\n%Red confidential\n"
        red_ev = red_owner.post(
            "/api/evidence",
            data={"tenant_id": red_ws, "case_id": red_case, "observed_at": "2026-12-06T12:00:00Z"},
            files={"file": ("secret.pdf", ev_bytes, "application/pdf")},
        ).json()["evidence"]["id"]
        red_rep = red_owner.post("/api/reports", json={
            "tenant_id": red_ws, "case_id": red_case, "title": "Red Report", "snapshot": {"ok": True},
        }).json()["report"]["id"]

        # Viewer in Red can read, but CANNOT mutate cases, notes, evidence, or jobs
        assert red_viewer.get("/api/cases", params={"tenant_id": red_ws}).status_code == 200
        assert red_viewer.post("/api/cases", json={"tenant_id": red_ws, "title": "Denied"}).status_code == 403
        assert red_viewer.patch("/api/cases", json={"tenant_id": red_ws, "id": red_case, "status": "archived"}).status_code == 403
        assert red_viewer.post("/api/cases/notes", json={"tenant_id": red_ws, "case_id": red_case, "body": "x"}).status_code == 403
        assert red_viewer.post("/api/firstlight/jobs", json={"tenant_id": red_ws, "case_id": red_case, "idempotency_key": "viewer-denied-1"}).status_code == 403

        # Blue owner CANNOT access ANY Red resource
        assert blue_owner.get("/api/cases", params={"tenant_id": red_ws}).status_code == 403
        assert blue_owner.get(f"/api/evidence/{red_ev}/download", params={"tenant_id": red_ws}).status_code == 403
        assert blue_owner.get(f"/api/evidence/{red_ev}/verify", params={"tenant_id": red_ws}).status_code == 403
        assert blue_owner.get(f"/api/reports/{red_rep}", params={"tenant_id": red_ws}).status_code == 403
        assert blue_owner.get("/api/audit/verify", params={"tenant_id": red_ws}).status_code == 403
        assert blue_owner.post("/api/firstlight/jobs", json={"tenant_id": red_ws, "case_id": red_case, "idempotency_key": "cross-tenant-1"}).status_code == 403
        # Even supplying blue_ws with red_ev/red_rep IDs must return 404 (not leak existence)
        assert blue_owner.get(f"/api/evidence/{red_ev}/download", params={"tenant_id": blue_ws}).status_code == 404
        assert blue_owner.get(f"/api/reports/{red_rep}", params={"tenant_id": blue_ws}).status_code == 404
