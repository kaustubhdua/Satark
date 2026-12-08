from __future__ import annotations

import hashlib
import os
import threading
from pathlib import Path
from datetime import timedelta

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.pool import StaticPool

import satark_backend as backend
from firstlight_investigation_worker import InvestigationJobWorker
from firstlight_engine import investigate_case


@pytest.fixture()
def database(monkeypatch, tmp_path):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    backend.SessionLocal.configure(bind=engine)
    backend.Base.metadata.drop_all(engine)
    backend.Base.metadata.create_all(engine)
    monkeypatch.setenv("SATARK_EVIDENCE_DIR", str(tmp_path / "evidence"))
    yield engine
    backend.Base.metadata.drop_all(engine)
    engine.dispose()
    backend.SessionLocal.configure(bind=backend.engine)


def seed_job():
    db = backend.SessionLocal()
    user = backend.User(email="worker@example.test", password_hash="not-used")
    db.add(user)
    db.flush()
    tenant = backend.Tenant(name="IR", created_by=user.id)
    db.add(tenant)
    db.flush()
    db.add(backend.Membership(tenant_id=tenant.id, user_id=user.id, role="owner"))
    case = backend.Case(tenant_id=tenant.id, title="Suspicious login", created_by=user.id)
    db.add(case)
    db.flush()
    job = backend.InvestigationJob(tenant_id=tenant.id, case_id=case.id, requested_by=user.id)
    db.add(job)
    db.commit()
    result = (tenant.id, case.id, user.id, job.id)
    db.close()
    return result


def test_worker_claims_and_persists_investigation(database, monkeypatch):
    monkeypatch.delenv("FIRSTLIGHT_MODEL_AGENTS_ENABLED", raising=False)
    tenant_id, case_id, user_id, job_id = seed_job()
    worker = InvestigationJobWorker()
    outcome = worker.run_once()
    assert outcome["status"] == "succeeded"
    assert outcome["job_id"] == job_id
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    report = db.scalar(select(backend.Report).where(backend.Report.case_id == case_id))
    assert job.status == "succeeded"
    assert len(job.result_sha256) == 64
    assert report is not None
    assert report.snapshot_sha256 == job.result_sha256
    assert job.result["agent_analysis"]["mode"] == "deterministic_only"
    db.close()


def test_worker_persists_optional_local_agent_results_without_replacing_deterministic_findings(database, monkeypatch):
    tenant_id, case_id, user_id, job_id = seed_job()
    root = Path(os.environ["SATARK_EVIDENCE_DIR"])
    object_dir = root / tenant_id / case_id
    object_dir.mkdir(parents=True, exist_ok=True)
    raw = b'{"event_id":"agent-evidence-1","timestamp":"2026-11-09T10:00:00Z","source":"test","kind":"auth","summary":"Test login event"}'
    object_path = object_dir / "agent-evidence.json"
    object_path.write_bytes(raw)
    evidence_id = "55555555-5555-4555-8555-555555555555"
    db = backend.SessionLocal()
    db.add(backend.Evidence(
        id=evidence_id, tenant_id=tenant_id, case_id=case_id, object_key=str(object_path),
        source_label="Test", event_kind="authentication", observed_at=backend.utcnow(),
        summary="Test login event", source_sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw), content_type="application/json",
        original_filename="agent-evidence.json", metadata_json={}, created_by=user_id,
    ))
    db.commit()
    db.close()
    observed = []

    def fake_agents(evidence):
        observed.extend(evidence)
        return {
            "enabled": True, "mode": "independent_local_model_agents",
            "agents": [{"agent_id": "timeline_analyst", "status": "ok", "summary": "Advisory only."}],
            "limitations": ["Mocked local model result."],
        }

    monkeypatch.setattr("firstlight_investigation_worker.run_independent_agents", fake_agents)
    outcome = InvestigationJobWorker().run_once()
    assert outcome["status"] == "succeeded"
    assert len(observed) == 1
    assert observed[0]["id"] == evidence_id
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    assert job.result["agent_analysis"]["mode"] == "independent_local_model_agents"
    assert job.result["investigation"]["findings"] is not None
    assert "No live response action was executed." in job.result["limitations"]
    db.close()


def test_worker_excludes_tampered_evidence_from_rules_and_agents(database, monkeypatch):
    tenant_id, case_id, user_id, job_id = seed_job()
    root = Path(os.environ["SATARK_EVIDENCE_DIR"])
    object_dir = root / tenant_id / case_id
    object_dir.mkdir(parents=True, exist_ok=True)
    raw = b'{"process":"powershell.exe","parent":"OUTLOOK.EXE"}'
    object_path = object_dir / "tampered-evidence.json"
    object_path.write_bytes(raw)
    evidence_id = "77777777-7777-4777-8777-777777777777"
    db = backend.SessionLocal()
    db.add(backend.Evidence(
        id=evidence_id, tenant_id=tenant_id, case_id=case_id, object_key=str(object_path),
        source_label="EDR", event_kind="process", observed_at=backend.utcnow(),
        summary="Untrusted process event", source_sha256="0" * 64,
        size_bytes=len(raw), content_type="application/json",
        original_filename="tampered-evidence.json",
        metadata_json={"source_details": {"process": "powershell.exe", "parent": "OUTLOOK.EXE"}},
        created_by=user_id,
    ))
    db.commit()
    db.close()
    observed = []
    monkeypatch.setattr(
        "firstlight_investigation_worker.run_independent_agents",
        lambda evidence: observed.extend(evidence) or {"enabled": False, "mode": "deterministic_only", "agents": [], "limitations": []},
    )

    outcome = InvestigationJobWorker().run_once()
    assert outcome["status"] == "succeeded"
    assert observed == []
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    assert job.result["integrity_summary"] == {"total": 1, "verified": 0, "mismatched": 1}
    assert job.result["excluded_evidence_ids"] == [evidence_id]
    assert all(
        f["title"] == "No rule matched — analyst review required" and f["evidence_ids"] == []
        for f in job.result["investigation"]["findings"]
    )
    db.close()


def test_worker_keeps_deterministic_result_when_local_agents_fail(database, monkeypatch):
    tenant_id, case_id, user_id, job_id = seed_job()
    monkeypatch.setenv("FIRSTLIGHT_MODEL_AGENTS_ENABLED", "true")
    monkeypatch.setattr("firstlight_investigation_worker.run_independent_agents",
                        lambda _evidence: (_ for _ in ()).throw(RuntimeError("local Ollama unavailable")))
    outcome = InvestigationJobWorker().run_once()
    assert outcome["status"] == "succeeded"
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    assert job.result["agent_analysis"]["mode"] == "agent_error"
    assert job.result["investigation"] is not None
    db.close()


def test_worker_uses_normalized_sensor_metadata_to_create_evidence_linked_findings(database):
    tenant_id, case_id, user_id, job_id = seed_job()
    root = Path(os.environ["SATARK_EVIDENCE_DIR"])
    object_dir = root / tenant_id / case_id / "sensor"
    object_dir.mkdir(parents=True, exist_ok=True)
    raw = b'{"observed":"2026-11-09T10:00:00Z","process":"powershell.exe","parent":"outlook.exe"}'
    evidence_id = "44444444-4444-4444-8444-444444444444"
    object_path = object_dir / "sensor-source.json"
    object_path.write_bytes(raw)
    db = backend.SessionLocal()
    db.add(backend.Evidence(
        id=evidence_id, tenant_id=tenant_id, case_id=case_id, object_key=str(object_path),
        source_label="Native Sensor", event_kind="process",
        observed_at=backend.utcnow(), summary="Script interpreter launched by mail client",
        source_sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw),
        content_type="application/json", original_filename="sensor-source.json",
        metadata_json={"provider": "firstlight-native-sensor", "rule": "unusual_parent_child",
                       "process": "powershell.exe", "parent": "outlook.exe", "host": "LAB-01"},
        created_by=user_id,
    ))
    db.commit()
    db.close()
    result = InvestigationJobWorker().run_once()
    assert result["status"] == "succeeded"
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    findings = db.scalars(select(backend.Finding).where(
        backend.Finding.tenant_id == tenant_id, backend.Finding.case_id == case_id
    )).all()
    assert job.result["investigation"]["findings"]
    assert any(evidence_id in row.evidence_refs for row in findings)
    assert any("process ancestry" in row.title for row in findings)
    db.close()


def test_worker_reads_event_fields_from_source_details_saved_by_the_web_app(database):
    tenant_id, case_id, user_id, job_id = seed_job()
    root = Path(os.environ["SATARK_EVIDENCE_DIR"])
    object_dir = root / tenant_id / case_id / "web"
    object_dir.mkdir(parents=True, exist_ok=True)
    raw = b"{}"
    object_path = object_dir / "web-record.json"
    object_path.write_bytes(raw)
    db = backend.SessionLocal()
    db.add(backend.Evidence(
        id="55555555-5555-4555-8555-555555555555", tenant_id=tenant_id, case_id=case_id, object_key=str(object_path),
        source_label="EDR", event_kind="process", observed_at=backend.utcnow(), summary="Process started",
        source_sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw), content_type="application/json",
        original_filename="evidence.json", created_by=user_id,
        # Shape written by the web app: event fields nested beside its own bookkeeping keys.
        metadata_json={"source_details": {"parent": "OUTLOOK.EXE", "process": "powershell.exe"},
                       "local_evidence_id": "E6", "browser_record_sha256": "x"},
    ))
    db.commit()
    db.close()
    assert InvestigationJobWorker().run_once()["status"] == "succeeded"
    db = backend.SessionLocal()
    titles = [row.title for row in db.scalars(select(backend.Finding).where(backend.Finding.case_id == case_id)).all()]
    db.close()
    assert "Unusual process ancestry" in titles


def test_worker_is_idle_when_queue_is_empty(database):
    assert InvestigationJobWorker().run_once() == {"status": "idle"}


def test_worker_retries_failure_then_marks_job_failed(database, monkeypatch):
    tenant_id, case_id, user_id, job_id = seed_job()
    monkeypatch.setattr("firstlight_investigation_worker.investigate_case",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("synthetic failure")))
    worker = InvestigationJobWorker()
    assert worker.run_once()["status"] == "failed"
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    assert job.status == "queued"
    assert job.attempts == 1
    job.max_attempts = 1
    db.commit()
    db.close()
    assert worker.run_once()["status"] == "idle"
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    assert job.status == "failed"
    assert job.error_code == "retry_limit_reached"
    db.close()


def test_worker_retry_backoff_is_persisted_across_worker_instances(database, monkeypatch):
    tenant_id, case_id, user_id, job_id = seed_job()
    monkeypatch.setattr("firstlight_investigation_worker.investigate_case",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("synthetic failure")))
    first_worker = InvestigationJobWorker(retry_base_seconds=30)
    assert first_worker.run_once()["status"] == "failed"

    # A second process/worker must observe the persisted delay, not immediately
    # reclaim the queued job just because it has a fresh in-memory retry counter.
    second_worker = InvestigationJobWorker(retry_base_seconds=30)
    assert second_worker.claim() is None

    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    job.updated_at = backend.utcnow() - timedelta(seconds=31)
    db.commit()
    db.close()
    claimed = second_worker.claim()
    assert claimed == (job_id, 2)


def test_worker_uses_expired_lease_for_recovery(database):
    tenant_id, case_id, user_id, job_id = seed_job()
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    job.status = "running"
    job.lease_until = backend.utcnow() - timedelta(seconds=1)
    db.commit()
    db.close()
    assert InvestigationJobWorker().run_once()["status"] == "succeeded"


def test_worker_rerun_updates_existing_findings_without_unique_conflict(database):
    tenant_id, case_id, user_id, _job_id = seed_job()
    root = Path(os.environ["SATARK_EVIDENCE_DIR"])
    object_dir = root / tenant_id / case_id / "web"
    object_dir.mkdir(parents=True, exist_ok=True)
    raw = b"{}"
    object_path = object_dir / "web-record.json"
    object_path.write_bytes(raw)
    db = backend.SessionLocal()
    db.add(backend.Evidence(
        id="66666666-6666-4666-8666-666666666666", tenant_id=tenant_id, case_id=case_id, object_key=str(object_path),
        source_label="EDR", event_kind="process", observed_at=backend.utcnow(), summary="Process started",
        source_sha256=hashlib.sha256(raw).hexdigest(), size_bytes=len(raw), content_type="application/json",
        original_filename="evidence.json", created_by=user_id,
        metadata_json={"source_details": {"parent": "OUTLOOK.EXE", "process": "powershell.exe"}},
    ))
    db.commit()
    db.close()

    worker = InvestigationJobWorker()
    assert worker.run_once()["status"] == "succeeded"

    # Enqueue a second investigation job for the same case and verify upsert succeeds.
    db = backend.SessionLocal()
    second_job = backend.InvestigationJob(
        tenant_id=tenant_id, case_id=case_id, requested_by=user_id,
        idempotency_key="job-rerun-0002",
    )
    db.add(second_job)
    db.commit()
    db.close()

    assert worker.run_once()["status"] == "succeeded"
    db = backend.SessionLocal()
    findings = db.scalars(select(backend.Finding).where(backend.Finding.case_id == case_id)).all()
    db.close()
    assert len(findings) >= 1
    assert any("Unusual process ancestry" in row.title for row in findings)


def test_worker_heartbeat_renews_current_lease(database):
    tenant_id, case_id, user_id, job_id = seed_job()
    worker = InvestigationJobWorker(lease_seconds=15)
    claimed = worker.claim()
    assert claimed is not None
    claimed_id, attempt = claimed
    assert claimed_id == job_id
    db = backend.SessionLocal()
    before = db.get(backend.InvestigationJob, job_id).lease_until
    db.close()

    class StopAfterOneHeartbeat:
        def __init__(self):
            self.calls = 0

        def wait(self, _interval):
            self.calls += 1
            return self.calls > 1

    lost = threading.Event()
    worker._heartbeat(job_id, attempt, StopAfterOneHeartbeat(), lost)
    assert not lost.is_set()
    db = backend.SessionLocal()
    after = db.get(backend.InvestigationJob, job_id).lease_until
    db.close()
    assert after > before


def test_worker_heartbeat_refuses_to_renew_a_reclaimed_attempt(database):
    tenant_id, case_id, user_id, job_id = seed_job()
    worker = InvestigationJobWorker(lease_seconds=15)
    claimed = worker.claim()
    assert claimed is not None
    claimed_id, attempt = claimed
    assert claimed_id == job_id
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    job.attempts = attempt + 1
    db.commit()
    db.close()

    class StopAfterOneHeartbeat:
        def __init__(self):
            self.calls = 0

        def wait(self, _interval):
            self.calls += 1
            return self.calls > 1

    lost = threading.Event()
    worker._heartbeat(job_id, attempt, StopAfterOneHeartbeat(), lost)
    assert lost.is_set()


def test_worker_reclaims_running_job_with_missing_lease(database):
    tenant_id, case_id, user_id, job_id = seed_job()
    db = backend.SessionLocal()
    job = db.get(backend.InvestigationJob, job_id)
    job.status = "running"
    job.lease_until = None
    db.commit()
    db.close()
    claimed = InvestigationJobWorker().claim()
    assert claimed is not None
    assert claimed[0] == job_id



def test_worker_retry_backoff_is_bounded_and_exponential():
    from firstlight_investigation_worker import _retry_delay

    assert _retry_delay(5, 1) == 5
    assert _retry_delay(5, 2) == 10
    assert _retry_delay(5, 3) == 20
    assert _retry_delay(5, 5) == 60
    assert _retry_delay(5, 20) == 60
    assert _retry_delay(0, 1) == 1
