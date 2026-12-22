"""Self-hosted durable FIRSTLIGHT investigation worker.

Claims SATARK jobs from the same SQLAlchemy database used by the API.
No Supabase REST, Storage, service-role credential, or hosted auth dependency.
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
import time
import sys
import threading
from datetime import timedelta, timezone

from fastapi import HTTPException
from sqlalchemy import case, or_, select, update

from firstlight_engine import investigate_case, sha256_record, stored_evidence_details
from firstlight_agents import run_independent_agents
from satark_backend import (
    Case, Evidence, Finding, InvestigationJob, Report, SessionLocal, audit,
    read_evidence_object, set_rls_user_context, set_rls_worker_context, utcnow,
)

MAX_EVIDENCE = 500
MAX_TOTAL_EVIDENCE_BYTES = 32 * 1024 * 1024
MAX_RESULT_BYTES = 1024 * 1024


def canonical(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _lease_is_current(job: InvestigationJob, now=None) -> bool:
    lease_until = job.lease_until
    if lease_until is None:
        return False
    if lease_until.tzinfo is None:
        lease_until = lease_until.replace(tzinfo=timezone.utc)
    return lease_until >= (now or utcnow())


class InvestigationJobWorker:
    def __init__(self, lease_seconds: int = 120, retry_base_seconds: float = 5):
        if not 15 <= lease_seconds <= 600:
            raise ValueError("lease_seconds must be between 15 and 600")
        if not 1 <= float(retry_base_seconds) <= 60:
            raise ValueError("retry_base_seconds must be between 1 and 60")
        self.lease_seconds = lease_seconds
        self.retry_base_seconds = float(retry_base_seconds)

    def claim(self):
        db = SessionLocal()
        set_rls_worker_context(db)
        try:
            now = utcnow()
            retry_ready_before = case(
                (InvestigationJob.attempts <= 1,
                    now - timedelta(seconds=self.retry_base_seconds)),
                (InvestigationJob.attempts == 2,
                    now - timedelta(seconds=min(60.0, self.retry_base_seconds * 2))),
                (InvestigationJob.attempts == 3,
                    now - timedelta(seconds=min(60.0, self.retry_base_seconds * 4))),
                (InvestigationJob.attempts == 4,
                    now - timedelta(seconds=min(60.0, self.retry_base_seconds * 8))),
                else_=now - timedelta(seconds=min(60.0, self.retry_base_seconds * 16)),
            )
            queued_ready = (InvestigationJob.status == "queued") & or_(
                InvestigationJob.attempts == 0,
                InvestigationJob.attempts >= InvestigationJob.max_attempts,
                InvestigationJob.updated_at <= retry_ready_before,
            )
            expired_running = (InvestigationJob.status == "running") & (
                InvestigationJob.lease_until.is_(None) | (InvestigationJob.lease_until < now)
            )
            query = (select(InvestigationJob)
                .where(or_(queued_ready, expired_running))
                .order_by(InvestigationJob.created_at.asc())
                .limit(1)
                .with_for_update(skip_locked=True))
            job = db.scalar(query)
            if not job:
                return None
            if job.attempts >= job.max_attempts:
                job.status = "failed"
                job.error_code = "retry_limit_reached"
                job.updated_at = now
                db.commit()
                return None
            job.status = "running"
            job.attempts += 1
            job.lease_until = now + timedelta(seconds=self.lease_seconds)
            job.updated_at = now
            db.commit()
            return job.id, job.attempts
        finally:
            db.close()

    def _heartbeat(self, job_id: str, attempt: int, stop: threading.Event, lost: threading.Event) -> None:
        interval = max(1.0, self.lease_seconds / 3)
        while not stop.wait(interval):
            db = SessionLocal()
            try:
                set_rls_worker_context(db)
                now = utcnow()
                result = db.execute(update(InvestigationJob).where(
                    InvestigationJob.id == job_id,
                    InvestigationJob.status == "running",
                    InvestigationJob.attempts == attempt,
                    InvestigationJob.lease_until >= now,
                ).values(lease_until=now + timedelta(seconds=self.lease_seconds), updated_at=now))
                db.commit()
                if result.rowcount != 1:
                    lost.set()
                    return
            except Exception:
                db.rollback()
                # Fail closed: a worker that cannot prove its lease is current
                # must not publish a report or overwrite a newer attempt.
                lost.set()
                return
            finally:
                db.close()

    def run_once(self):
        claimed = self.claim()
        if not claimed:
            return {"status": "idle"}
        job_id, attempt = claimed
        stop_heartbeat = threading.Event()
        lease_lost = threading.Event()
        heartbeat = threading.Thread(
            target=self._heartbeat,
            args=(job_id, attempt, stop_heartbeat, lease_lost),
            name=f"firstlight-lease-{job_id[:8]}",
            daemon=True,
        )
        heartbeat.start()
        db = SessionLocal()
        set_rls_worker_context(db)
        try:
            job = db.get(InvestigationJob, job_id)
            if (not job or job.status != "running" or job.attempts != attempt
                    or lease_lost.is_set()):
                return {"status": "lost_lease", "job_id": job_id}
            set_rls_user_context(db, job.requested_by)
            case = db.scalar(select(Case).where(Case.id == job.case_id, Case.tenant_id == job.tenant_id))
            if not case:
                raise ValueError("case_not_found")
            evidence = db.scalars(select(Evidence).where(
                Evidence.tenant_id == job.tenant_id, Evidence.case_id == job.case_id
            ).order_by(Evidence.observed_at.asc()).limit(MAX_EVIDENCE + 1)).all()
            if len(evidence) > MAX_EVIDENCE:
                raise ValueError("evidence_limit_exceeded")
            envelopes = []
            integrity = []
            total_evidence_bytes = 0
            for item in evidence:
                try:
                    raw = read_evidence_object(item.object_key, db)
                except HTTPException:
                    raise ValueError("evidence_object_missing")
                except OSError:
                    raise ValueError("evidence_object_missing")
                if len(raw) > 4 * 1024 * 1024:
                    raise ValueError("evidence_object_too_large")
                total_evidence_bytes += len(raw)
                if total_evidence_bytes > MAX_TOTAL_EVIDENCE_BYTES:
                    raise ValueError("case_evidence_bytes_exceeded")
                actual = hashlib.sha256(raw).hexdigest()
                valid = actual == item.source_sha256
                integrity.append({"evidence_id": item.id, "valid": valid,
                    "status": "VERIFIED" if valid else "HASH MISMATCH"})
                details = {}
                if valid and item.content_type == "application/json":
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                        # Original event fields live under metadata.source_details; the
                        # helper keeps the sensor's endpoint identity alongside them.
                        details = stored_evidence_details(item.metadata_json, parsed)
                    except (ValueError, UnicodeDecodeError):
                        details = {}
                observed_at = item.observed_at
                created_at = item.created_at
                if observed_at.tzinfo is None:
                    observed_at = observed_at.replace(tzinfo=timezone.utc)
                if created_at.tzinfo is None:
                    created_at = created_at.replace(tzinfo=timezone.utc)
                record = {"event_id": item.id, "timestamp": observed_at.isoformat(),
                    "source": item.source_label, "kind": item.event_kind,
                    "summary": item.summary if valid else "[Evidence excluded: stored-byte digest mismatch]",
                    "details": details}
                envelopes.append({"evidence_id": item.id, "record": record,
                    "sha256": sha256_record(record) if valid else "0" * 64,
                    "collected_at": created_at.isoformat(),
                    "integrity_status": "verified" if valid else "mismatch"})
            # A mismatched evidence object is reported in the integrity summary,
            # but its bytes and database metadata are never fed to the rules or agents.
            trusted_envelopes = [item for item in envelopes if item["integrity_status"] == "verified"]
            result = investigate_case({"case_id": case.id, "title": case.title}, trusted_envelopes)
            agent_events = [{
                "id": item["record"]["event_id"],
                "time": item["record"]["timestamp"],
                "source": item["record"]["source"],
                "kind": item["record"]["kind"],
                "summary": item["record"]["summary"],
                "details": item["record"]["details"],
                "integrity": item["integrity_status"],
            } for item in trusted_envelopes]
            try:
                agent_analysis = run_independent_agents(agent_events)
            except Exception:
                # Optional local model failures never suppress deterministic results.
                agent_analysis = {
                    "enabled": os.getenv("FIRSTLIGHT_MODEL_AGENTS_ENABLED", "").lower() in {"1", "true", "yes"},
                    "mode": "agent_error", "agents": [],
                    "limitations": ["Local model agents failed; deterministic findings remain authoritative."],
                }
            payload = {"schema_version": "1.1", "case_id": case.id, "integrity": integrity,
                "integrity_summary": {"total": len(integrity),
                    "verified": sum(1 for x in integrity if x["valid"]),
                    "mismatched": sum(1 for x in integrity if not x["valid"])},
                "investigation": result, "agent_analysis": agent_analysis,
                "excluded_evidence_ids": [item["evidence_id"] for item in envelopes
                    if item["integrity_status"] != "verified"],
                "limitations": ["Only evidence already stored in this SATARK case was analyzed.",
                    "Stored-byte digest checks do not prove original source authenticity.",
                    "Optional local model analysis is advisory; deterministic findings remain authoritative.",
                    "Evidence with mismatched stored-byte digests was excluded from analysis.",
                    "No live response action was executed."]}
            encoded = canonical(payload)
            if len(encoded) > MAX_RESULT_BYTES:
                raise ValueError("result_too_large")
            digest = hashlib.sha256(encoded).hexdigest()
            report = Report(tenant_id=job.tenant_id, case_id=job.case_id,
                title="FIRSTLIGHT investigation", snapshot=payload, snapshot_sha256=digest,
                report_version=1, created_by=job.requested_by)
            evidence_ids = {item.id for item in evidence}
            for index, finding in enumerate(result.get("findings", [])):
                if not isinstance(finding, dict):
                    continue
                finding_key = str(finding.get("finding_id") or f"finding-{index}")[:160]
                refs = finding.get("evidence_ids", [])
                refs = [value for value in refs if isinstance(value, str) and value in evidence_ids]
                title = str(finding.get("title") or "Untitled finding")[:240]
                severity = str(finding.get("severity") or "unknown")[:16]
                detail = str(finding.get("explanation") or "")[:8192]
                existing = db.scalar(select(Finding).where(
                    Finding.tenant_id == job.tenant_id,
                    Finding.case_id == job.case_id,
                    Finding.finding_key == finding_key,
                ))
                if existing:
                    existing.title = title
                    existing.severity = severity
                    existing.detail = detail
                    existing.evidence_refs = refs
                    existing.source = "FIRSTLIGHT deterministic rules"
                else:
                    db.add(Finding(
                        tenant_id=job.tenant_id, case_id=job.case_id,
                        finding_key=finding_key, title=title, severity=severity,
                        detail=detail, evidence_refs=refs,
                        source="FIRSTLIGHT deterministic rules",
                        confidence=None, created_by=job.requested_by,
                    ))
            db.add(report)
            db.flush()
            # Fence stale workers immediately before publishing results. A
            # reclaimed job has a newer attempt number and cannot be overwritten.
            if lease_lost.is_set():
                raise ValueError("lease_lost")
            current_job = db.scalar(select(InvestigationJob).where(
                InvestigationJob.id == job_id
            ).with_for_update().execution_options(populate_existing=True))
            if (not current_job or current_job.status != "running"
                    or current_job.attempts != attempt
                    or not _lease_is_current(current_job)):
                return {"status": "lost_lease", "job_id": job_id}
            job = current_job
            job.status = "succeeded"
            job.result = payload
            job.result_sha256 = digest
            job.error_code = None
            job.lease_until = None
            job.updated_at = utcnow()
            audit(db, job.tenant_id, job.requested_by, "investigation.completed",
                {"job_id": job.id, "report_id": report.id, "result_sha256": digest})
            if lease_lost.is_set():
                raise ValueError("lease_lost")
            db.commit()
            return {"status": "succeeded", "job_id": job.id, "result_sha256": digest}
        except Exception as exc:
            db.rollback()
            if lease_lost.is_set() or str(exc) == "lease_lost":
                return {"status": "lost_lease", "job_id": job_id}
            code = str(exc) if str(exc) in {
                "case_not_found", "evidence_limit_exceeded", "evidence_object_missing",
                "evidence_object_too_large", "case_evidence_bytes_exceeded", "result_too_large",
            } else "investigation_failed"
            job = db.scalar(select(InvestigationJob).where(
                InvestigationJob.id == job_id
            ).with_for_update())
            if (job and job.status == "running" and job.attempts == attempt
                    and _lease_is_current(job)):
                job.error_code = code
                job.status = "queued" if job.attempts < job.max_attempts else "failed"
                job.lease_until = None
                job.updated_at = utcnow()
                db.commit()
                return {"status": "failed", "job_id": job_id, "error_code": code}
            return {"status": "lost_lease", "job_id": job_id}
        finally:
            stop_heartbeat.set()
            heartbeat.join(timeout=max(2.0, self.lease_seconds / 3 + 1))
            db.close()


def _retry_delay(base_seconds: float, consecutive_failures: int) -> float:
    """Bounded exponential backoff for database outages and failed job retries."""
    base = max(1.0, float(base_seconds))
    exponent = min(4, max(0, int(consecutive_failures) - 1))
    return min(60.0, base * (2 ** exponent))


def drain(worker, budget_seconds: float, clock=time.monotonic) -> dict:
    """Process queued jobs until the queue is empty or the time budget is spent, then return a summary.

    For hosts without a long-running process (a scheduled job): each claim still uses the lease, so two drains
    or a drain and a resident worker never run the same job twice."""
    deadline = clock() + max(1.0, budget_seconds)
    counts = {"completed": 0, "failed": 0, "lost_lease": 0, "errors": 0}
    while clock() < deadline:
        try:
            result = worker.run_once()
        except Exception:
            counts["errors"] += 1  # driver errors can contain connection strings; only the count is reported
            if counts["errors"] >= 3:
                break
            continue
        status = result.get("status")
        if status == "idle":
            return {"status": "drained", **counts}
        counts[status if status in counts else "completed"] += 1
    return {"status": "time_budget_reached", **counts}


def main():
    if "--drain" in sys.argv[1:]:
        budget = float(os.getenv("FIRSTLIGHT_DRAIN_SECONDS", "240"))
        worker = InvestigationJobWorker(int(os.getenv("FIRSTLIGHT_JOB_LEASE_SECONDS", "120")), 1.0)
        summary = drain(worker, budget)
        print(json.dumps(summary), flush=True)
        raise SystemExit(0 if summary["errors"] == 0 else 1)
    poll = max(1.0, min(60.0, float(os.getenv("FIRSTLIGHT_JOB_POLL_SECONDS", "5"))))
    worker = InvestigationJobWorker(
        int(os.getenv("FIRSTLIGHT_JOB_LEASE_SECONDS", "120")),
        float(os.getenv("FIRSTLIGHT_JOB_RETRY_BASE_SECONDS", str(poll))),
    )
    stop = threading.Event()

    def request_stop(_signum, _frame):
        stop.set()

    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    consecutive_failures = 0
    while not stop.is_set():
        try:
            result = worker.run_once()
            status = result.get("status")
            if status == "idle":
                consecutive_failures = 0
                stop.wait(poll)
            elif status == "failed":
                consecutive_failures += 1
                delay = _retry_delay(poll, consecutive_failures)
                print(json.dumps({
                    "status": "retry_backoff",
                    "error_code": result.get("error_code", "investigation_failed"),
                    "retry_in_seconds": delay,
                }), flush=True)
                stop.wait(delay)
            elif status == "lost_lease":
                stop.wait(min(poll, 2.0))
            else:
                consecutive_failures = 0
        except Exception:
            consecutive_failures += 1
            delay = _retry_delay(poll, consecutive_failures)
            # Driver errors can contain connection strings; log only a safe code.
            print(json.dumps({
                "status": "worker_unavailable",
                "error_code": "worker_unavailable",
                "retry_in_seconds": delay,
            }), flush=True)
            stop.wait(delay)


if __name__ == "__main__":
    main()
