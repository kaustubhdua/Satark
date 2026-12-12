"""Sensor key lifecycle and membership changes, driven through the real API."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

import satark_backend as backend
from test_firstlight_native_idempotency import env, line_event, origin, post  # noqa: F401

BASE = "/api/firstlight/native-sensors"


def audit_actions(engine, tenant):
    with Session(engine) as db:
        return [a.event_type for a in db.scalars(select(backend.AuditEvent).where(backend.AuditEvent.tenant_id == tenant))]


def test_enrollment_and_rotation_responses_are_never_cached(env):
    c = env.user("owner@example.test")
    tenant, case = env.workspace(c, "A")
    r = c.post(f"{BASE}/enrollments", json={"tenant_id": tenant, "case_id": case, "name": "s1"}, headers=origin())
    assert r.status_code == 201 and r.headers["cache-control"] == "no-store"
    rot = c.post(f"{BASE}/enrollments/{r.json()['sensor_id']}/rotate", headers=origin())
    assert rot.status_code == 200 and rot.headers["cache-control"] == "no-store"
    listing = c.get(f"{BASE}/enrollments", params={"tenant_id": tenant})
    assert "sensor_key" not in listing.text and "key_encrypted" not in listing.text


def test_rotation_invalidates_the_old_key_and_is_audited(env):
    c = env.user("owner@example.test")
    tenant, case = env.workspace(c, "A")
    sensor, old_key = env.enroll(c, tenant, case)
    assert post(c, sensor, old_key, [line_event(cursor="1:1:0:0")]).status_code == 202
    rot = c.post(f"{BASE}/enrollments/{sensor}/rotate", headers=origin()).json()
    new_key = bytes.fromhex(rot["sensor_key"])
    assert new_key != old_key
    assert post(c, sensor, old_key, [line_event(cursor="1:1:0:1")]).status_code == 401
    assert post(c, sensor, new_key, [line_event(cursor="1:1:0:1")]).status_code == 202
    assert "native_sensor.key_rotated" in audit_actions(env.engine, tenant)


def test_revocation_blocks_ingest_polling_and_rotation_then_reenrollment_works(env):
    c = env.user("owner@example.test")
    tenant, case = env.workspace(c, "A")
    sensor, key = env.enroll(c, tenant, case)
    assert c.post(f"{BASE}/enrollments/{sensor}/revoke", headers=origin()).json()["status"] == "revoked"
    assert post(c, sensor, key, [line_event()]).status_code == 401
    assert c.post(f"{BASE}/enrollments/{sensor}/rotate", headers=origin()).status_code == 409
    # Revoking again is harmless and does not duplicate the audit entry.
    assert c.post(f"{BASE}/enrollments/{sensor}/revoke", headers=origin()).status_code == 200
    assert audit_actions(env.engine, tenant).count("native_sensor.revoked") == 1
    new_sensor, new_key = env.enroll(c, tenant, case, name="replacement")
    assert new_sensor != sensor
    assert post(c, new_sensor, new_key, [line_event()]).status_code == 202
    assert post(c, sensor, key, [line_event(cursor="9:9:9:9")]).status_code == 401


def test_another_tenants_user_cannot_list_rotate_or_revoke(env):
    owner, other = env.user("owner@example.test"), env.user("other@example.test")
    tenant, case = env.workspace(owner, "A")
    env.workspace(other, "B")
    sensor, key = env.enroll(owner, tenant, case)
    assert other.get(f"{BASE}/enrollments", params={"tenant_id": tenant}).status_code in {403, 404}
    assert other.post(f"{BASE}/enrollments/{sensor}/rotate", headers=origin()).status_code in {403, 404}
    assert other.post(f"{BASE}/enrollments/{sensor}/revoke", headers=origin()).status_code in {403, 404}
    assert post(owner, sensor, key, [line_event()]).status_code == 202  # still valid


def _add_member(owner, tenant, email, role):
    r = owner.post("/api/workspaces/members", json={"tenant_id": tenant, "email": email, "role": role}, headers=origin())
    assert r.status_code in {200, 201}, r.text
    return r.json()["member"]["user_id"]


def test_removing_or_demoting_the_enrolling_actor_stops_ingestion(env):
    owner, analyst = env.user("owner@example.test"), env.user("analyst@example.test")
    tenant, case = env.workspace(owner, "A")
    member_id = _add_member(owner, tenant, "analyst@example.test", "analyst")
    sensor, key = env.enroll(analyst, tenant, case, name="analyst-sensor")
    assert post(owner, sensor, key, [line_event(cursor="1:1:0:0")]).status_code == 202
    demote = owner.patch("/api/workspaces/members", json={"tenant_id": tenant, "user_id": member_id, "role": "viewer"}, headers=origin())
    assert demote.status_code == 200, demote.text
    assert post(owner, sensor, key, [line_event(cursor="1:1:0:1")]).status_code in {401, 503}
    restore = owner.patch("/api/workspaces/members", json={"tenant_id": tenant, "user_id": member_id, "role": "analyst"}, headers=origin())
    assert restore.status_code == 200
    assert post(owner, sensor, key, [line_event(cursor="1:1:0:1")]).status_code == 202
    removed = owner.delete("/api/workspaces/members", params={"tenant_id": tenant, "user_id": member_id}, headers=origin())
    assert removed.status_code == 200
    # SQLite reports an unauthorised actor (503); on PostgreSQL RLS hides the
    # sensor row once the actor has no membership (401). Both fail closed.
    assert post(owner, sensor, key, [line_event(cursor="1:1:0:2")]).status_code in {401, 503}


def test_orphaned_sensor_can_still_be_revoked_by_an_owner(env):
    owner, analyst = env.user("owner@example.test"), env.user("analyst@example.test")
    tenant, case = env.workspace(owner, "A")
    member_id = _add_member(owner, tenant, "analyst@example.test", "analyst")
    sensor, key = env.enroll(analyst, tenant, case)
    owner.delete("/api/workspaces/members", params={"tenant_id": tenant, "user_id": member_id}, headers=origin())
    assert owner.post(f"{BASE}/enrollments/{sensor}/revoke", headers=origin()).json()["status"] == "revoked"
    assert post(owner, sensor, key, [line_event()]).status_code == 401
