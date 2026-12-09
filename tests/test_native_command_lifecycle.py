"""Native response command expiry, lost acknowledgements and at-most-once delivery."""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

import pytest

from firstlight_response_executor import ResponseExecutionError, ResponseLedger

SENSOR = "44444444-4444-4444-8444-444444444444"
OTHER = "55555555-5555-4555-8555-555555555555"
T, C = "tenant-a", "case-a"


class Clock:
    def __init__(self):
        self.value = datetime(2026, 12, 9, 9, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.value

    def advance(self, **kw):
        self.value += timedelta(**kw)


@pytest.fixture()
def ledger(tmp_path):
    clock = Clock()
    led = ResponseLedger(tmp_path / "ledger.sqlite3", clock=clock)
    led.clock = clock
    yield led
    led.close()


def queue(led, key="idem-0000000000000001", sensor=SENSOR):
    approval = led.create_approval(
        tenant_id=T, case_id=C, requested_by="requester", action="native.block_ip", target=sensor,
        reason="Confirmed malicious source", payload={"sensor_id": sensor, "ip_address": "8.8.8.8"},
        idempotency_key=key, expires_in_seconds=600,
    )
    led.decide(approval.approval_id, tenant_id=T, case_id=C, decided_by="approver", approve=True, decision_reason="ok")
    holder = {}

    def handler(item):
        holder["command"] = led.enqueue_native_command(item, sensor_id=sensor, executor_id="executor")
        return {"status": "submitted", "provider_reference": holder["command"], "detail": "queued"}

    led.execute_approved(approval.approval_id, tenant_id=T, case_id=C, executor_id="executor", handler=handler)
    return approval.approval_id, holder["command"]


def status(led, approval_id):
    return led.get_approval(approval_id, tenant_id=T, case_id=C).status


def test_unclaimed_command_expires_and_is_never_delivered_late(ledger):
    approval_id, _ = queue(ledger)
    ledger.clock.advance(minutes=11)
    assert ledger.claim_next_native_command(SENSOR) is None
    assert status(ledger, approval_id) == "unknown"
    events = [e["event_type"] for e in ledger.list_audit_events(tenant_id=T, case_id=C)]
    assert "native_command.expired" in events
    assert ledger.verify_audit_chain()


def test_command_is_delivered_at_most_once_under_concurrent_polling(ledger, tmp_path):
    queue(ledger)
    results, errors = [], []
    barrier = threading.Barrier(6)

    def poll():
        # Each poller has its own connection to the same persistent ledger file.
        mine = ResponseLedger(tmp_path / "ledger.sqlite3", clock=ledger.clock)
        try:
            barrier.wait()
            results.append(mine.claim_next_native_command(SENSOR))
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)
        finally:
            mine.close()

    threads = [threading.Thread(target=poll) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    assert sum(r is not None for r in results) == 1


def test_lost_acknowledgement_becomes_unknown_and_is_not_redelivered(ledger):
    approval_id, command_id = queue(ledger)
    assert ledger.claim_next_native_command(SENSOR)["command_id"] == command_id
    # Result never arrives. Within the grace period nothing is reconciled yet.
    ledger.clock.advance(minutes=10, seconds=30)
    assert ledger.reconcile_lost_native_acks() == 0
    assert status(ledger, approval_id) == "submitted"
    ledger.clock.advance(minutes=3)
    assert ledger.reconcile_lost_native_acks() == 1
    assert status(ledger, approval_id) == "unknown"
    assert ledger.claim_next_native_command(SENSOR) is None  # never auto-replayed
    assert ledger.reconcile_lost_native_acks() == 0  # idempotent
    assert "native_command.ack_lost" in [e["event_type"] for e in ledger.list_audit_events(tenant_id=T, case_id=C)]
    assert ledger.verify_audit_chain()


def test_polling_reconciles_lost_acks_automatically(ledger):
    approval_id, _ = queue(ledger)
    ledger.claim_next_native_command(SENSOR)
    ledger.clock.advance(minutes=15)
    assert ledger.claim_next_native_command(SENSOR) is None
    assert status(ledger, approval_id) == "unknown"


def test_late_result_after_lost_ack_cannot_overwrite_the_reconciled_state(ledger):
    approval_id, command_id = queue(ledger)
    ledger.claim_next_native_command(SENSOR)
    ledger.clock.advance(minutes=15)
    ledger.reconcile_lost_native_acks()
    with pytest.raises(ResponseExecutionError):
        ledger.complete_native_command(command_id, sensor_id=SENSOR, status="applied", detail="late result")
    assert status(ledger, approval_id) == "unknown"


def test_manual_recovery_requires_an_independent_verifier(ledger):
    approval_id, command_id = queue(ledger)
    ledger.claim_next_native_command(SENSOR)
    ledger.clock.advance(minutes=15)
    ledger.reconcile_lost_native_acks()
    for same in ("requester", "approver", "executor"):
        with pytest.raises(ResponseExecutionError):
            ledger.record_verification(approval_id, tenant_id=T, case_id=C, verifier_id=same,
                                       status="verified", provider_reference=command_id, detail="checked")
    done = ledger.record_verification(approval_id, tenant_id=T, case_id=C, verifier_id="verifier",
                                      status="verified", provider_reference=command_id, detail="nft list shows block")
    assert done.status == "verified"


def test_another_sensor_cannot_claim_or_complete_the_command(ledger):
    _, command_id = queue(ledger)
    assert ledger.claim_next_native_command(OTHER) is None
    ledger.claim_next_native_command(SENSOR)
    with pytest.raises(ResponseExecutionError):
        ledger.complete_native_command(command_id, sensor_id=OTHER, status="applied", detail="spoof")


def test_state_survives_restart_and_still_delivers_once(tmp_path):
    clock = Clock()
    first = ResponseLedger(tmp_path / "l.sqlite3", clock=clock)
    approval_id, command_id = queue(first)
    first.close()
    second = ResponseLedger(tmp_path / "l.sqlite3", clock=clock)
    try:
        assert second.claim_next_native_command(SENSOR)["command_id"] == command_id
        second.close()
        third = ResponseLedger(tmp_path / "l.sqlite3", clock=clock)
        try:
            assert third.claim_next_native_command(SENSOR) is None  # delivered once, not again after restart
            assert third.complete_native_command(command_id, sensor_id=SENSOR, status="applied", detail="ok")["status"] == "applied"
        finally:
            third.close()
    finally:
        pass


def test_failed_result_is_recorded_and_not_retried(ledger):
    approval_id, command_id = queue(ledger)
    ledger.claim_next_native_command(SENSOR)
    ledger.complete_native_command(command_id, sensor_id=SENSOR, status="failed", detail="nft refused")
    assert status(ledger, approval_id) == "failed"
    assert ledger.claim_next_native_command(SENSOR) is None
