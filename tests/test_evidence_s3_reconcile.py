"""S3 evidence reconciliation against a real boto3 client served by moto."""
from __future__ import annotations

import time
import uuid

import boto3
import pytest
from moto import mock_aws
from sqlalchemy.orm import Session

import evidence_store
from scripts.reconcile_evidence_objects import reconcile_s3
from test_firstlight_native_idempotency import env, line_event, post  # noqa: F401

BUCKET = "satark-evidence-test"
PREFIX = "evidence/"


@pytest.fixture()
def s3(monkeypatch):
    for name, value in {"AWS_ACCESS_KEY_ID": "test", "AWS_SECRET_ACCESS_KEY": "test", "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("SATARK_EVIDENCE_BACKEND", "s3")
    monkeypatch.setenv("SATARK_S3_BUCKET", BUCKET)
    monkeypatch.setenv("SATARK_S3_PREFIX", PREFIX)
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET)
        yield client


def keys(client):
    return {o["Key"] for o in client.list_objects_v2(Bucket=BUCKET, Prefix="").get("Contents", [])}


def test_s3_reconciliation_finds_orphans_and_missing_and_deletes_only_safe_ones(env, s3):
    c = env.user("a@example.test")
    tenant, case = env.workspace(c, "A")
    sensor, key = env.enroll(c, tenant, case)
    assert post(c, sensor, key, [line_event(cursor="1:1:0:0"), line_event(raw=b"another", cursor="1:1:0:1")]).status_code == 202
    stored = sorted(keys(s3))
    assert len(stored) == 2 and all(k.startswith(PREFIX) for k in stored)

    orphan = f"{PREFIX}{tenant}/{case}/{uuid.uuid4()}"
    s3.put_object(Bucket=BUCKET, Key=orphan, Body=b"left behind by a crashed request")
    foreign = f"{PREFIX}notes/readme.txt"  # not an evidence-shaped key: never touched
    s3.put_object(Bucket=BUCKET, Key=foreign, Body=b"operator file")
    s3.delete_object(Bucket=BUCKET, Key=stored[0])  # simulate a lost referenced object

    with Session(env.engine) as db:
        recent = reconcile_s3(db, grace_seconds=3600)
        assert recent["orphan_objects"] == [] and recent["skipped_recent"] == 1  # grace period protects in-flight writes
        later = time.time() + 7200
        dry = reconcile_s3(db, grace_seconds=3600, now=later)
        assert dry["orphan_objects"] == [f"s3://{BUCKET}/{orphan}"] and dry["deleted"] == []
        assert len(dry["referenced_but_missing"]) == 1
        assert orphan in keys(s3)
        done = reconcile_s3(db, grace_seconds=3600, delete_orphans=True, now=later)
        assert done["deleted"] == [f"s3://{BUCKET}/{orphan}"]
    remaining = keys(s3)
    assert orphan not in remaining and foreign in remaining and stored[1] in remaining


def test_listing_paginates(s3, monkeypatch):
    for index in range(1205):
        s3.put_object(Bucket=BUCKET, Key=f"{PREFIX}t/c/{index}", Body=b"x")
    assert len(evidence_store.list_objects()) == 1205
