from __future__ import annotations

from datetime import datetime, timedelta, timezone
import uuid

import pytest

import evidence_store
from scripts.reconcile_evidence_objects import reconcile_s3


class FakeS3Listing:
    def __init__(self, objects=None):
        self.objects = dict(objects or {})
        self.fail_delete = False
        self.calls = 0

    def list_objects_v2(self, Bucket, Prefix, MaxKeys, **kwargs):
        self.calls += 1
        rows = [
            {"Key": key, "LastModified": value}
            for (bucket, key), value in self.objects.items()
            if bucket == Bucket and key.startswith(Prefix)
        ]
        return {"Contents": rows, "IsTruncated": False}

    def delete_object(self, Bucket, Key):
        if self.fail_delete:
            raise RuntimeError("delete denied")
        self.objects.pop((Bucket, Key), None)


class FakeDB:
    def __init__(self, rows):
        self.rows = rows

    def execute(self, _query):
        return iter(self.rows)


def key(tenant=None, case=None, evidence=None):
    tenant = tenant or str(uuid.uuid4())
    case = case or str(uuid.uuid4())
    evidence = evidence or str(uuid.uuid4())
    return f"s3://satark-evidence/prod/{tenant}/{case}/{evidence}"


@pytest.fixture()
def configured_s3(monkeypatch):
    now = datetime.now(timezone.utc)
    fake = FakeS3Listing()
    monkeypatch.setattr(evidence_store, "client_factory", lambda: fake)
    monkeypatch.setenv("SATARK_EVIDENCE_BACKEND", "s3")
    monkeypatch.setenv("SATARK_S3_BUCKET", "satark-evidence")
    monkeypatch.setenv("SATARK_S3_PREFIX", "prod/")
    return fake, now


def test_s3_reconciliation_reports_old_orphans_recent_objects_and_missing_references(configured_s3):
    fake, now = configured_s3
    referenced = key()
    missing = key()
    orphan = key()
    recent = key()
    unrecognized = "s3://satark-evidence/prod/untrusted/nested/object"
    fake.objects.update({
        ("satark-evidence", referenced.removeprefix("s3://satark-evidence/")): now - timedelta(hours=3),
        ("satark-evidence", orphan.removeprefix("s3://satark-evidence/")): now - timedelta(hours=3),
        ("satark-evidence", recent.removeprefix("s3://satark-evidence/")): now - timedelta(minutes=2),
        ("satark-evidence", unrecognized.removeprefix("s3://satark-evidence/")): now - timedelta(hours=3),
    })
    rows = [("evidence-referenced", referenced), ("evidence-missing", missing)]
    report = reconcile_s3(FakeDB(rows), grace_seconds=3600, now=now.timestamp())
    assert report["orphan_objects"] == [orphan]
    assert report["deleted"] == []
    assert report["skipped_recent"] == 1
    assert report["referenced_but_missing"] == ["evidence-missing"]
    assert report["unrecognized_objects"] == [unrecognized]
    assert ("satark-evidence", referenced.removeprefix("s3://satark-evidence/")) in fake.objects


def test_s3_delete_orphans_never_deletes_referenced_or_recent_objects(configured_s3):
    fake, now = configured_s3
    referenced = key()
    orphan = key()
    recent = key()
    fake.objects.update({
        ("satark-evidence", referenced.removeprefix("s3://satark-evidence/")): now - timedelta(hours=3),
        ("satark-evidence", orphan.removeprefix("s3://satark-evidence/")): now - timedelta(hours=3),
        ("satark-evidence", recent.removeprefix("s3://satark-evidence/")): now - timedelta(minutes=2),
    })
    report = reconcile_s3(FakeDB([("evidence-1", referenced)]), grace_seconds=3600, delete_orphans=True, now=now.timestamp())
    assert report["deleted"] == [orphan]
    assert ("satark-evidence", orphan.removeprefix("s3://satark-evidence/")) not in fake.objects
    assert ("satark-evidence", referenced.removeprefix("s3://satark-evidence/")) in fake.objects
    assert ("satark-evidence", recent.removeprefix("s3://satark-evidence/")) in fake.objects


def test_s3_reconciliation_reports_foreign_bucket_references_without_deleting(configured_s3):
    fake, now = configured_s3
    foreign = "s3://attacker-bucket/prod/" + str(uuid.uuid4()) + "/" + str(uuid.uuid4()) + "/" + str(uuid.uuid4())
    report = reconcile_s3(FakeDB([("evidence-foreign", foreign)]), now=now.timestamp())
    assert report["invalid_references"] == [{"evidence_id": "evidence-foreign", "object_key": foreign}]
    assert report["deleted"] == []


def test_s3_listing_failure_is_not_reported_as_empty_bucket(configured_s3):
    fake, _ = configured_s3
    def fail(**_kwargs):
        raise RuntimeError("S3 unavailable")
    fake.list_objects_v2 = fail
    with pytest.raises(evidence_store.EvidenceStoreError):
        evidence_store.list_objects()


def test_s3_delete_failure_is_reported_and_not_claimed_deleted(configured_s3):
    fake, now = configured_s3
    orphan = key()
    fake.objects[("satark-evidence", orphan.removeprefix("s3://satark-evidence/"))] = now - timedelta(hours=3)
    fake.fail_delete = True
    report = reconcile_s3(FakeDB([]), grace_seconds=3600, delete_orphans=True, now=now.timestamp())
    assert report["orphan_objects"] == [orphan]
    assert report["deleted"] == []
    assert report["delete_failures"][0]["object_key"] == orphan
