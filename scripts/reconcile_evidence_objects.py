#!/usr/bin/env python3
"""Reconcile filesystem and S3 evidence objects against committed database rows.

Reports objects not referenced by committed evidence rows and evidence rows whose
objects are missing. With --delete-orphans, removes only old, unreferenced objects.
Objects younger than --grace-seconds are never touched because an in-flight request
may not have committed yet. S3 keys outside the configured bucket/prefix or canonical
tenant/case/evidence UUID layout are reported and never deleted.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def reconcile(db, root: Path, *, grace_seconds: int = 3600, delete_orphans: bool = False, now: float | None = None) -> dict:
    """Reconcile local filesystem objects; S3 keys are handled separately."""
    import satark_backend as backend

    now = time.time() if now is None else now
    root = root.resolve()
    referenced = {
        str(Path(key).resolve()): evidence_id
        for evidence_id, key in db.execute(select(backend.Evidence.id, backend.Evidence.object_key))
        if not str(key).startswith("s3://")
    }
    orphans, deleted, too_new, stray_partials = [], [], 0, []
    if root.is_dir():
        for tenant_dir in root.iterdir():
            if not (tenant_dir.is_dir() and not tenant_dir.is_symlink() and UUID_RE.fullmatch(tenant_dir.name)):
                continue
            for case_dir in tenant_dir.iterdir():
                if not (case_dir.is_dir() and not case_dir.is_symlink() and UUID_RE.fullmatch(case_dir.name)):
                    continue
                for path in case_dir.iterdir():
                    if path.is_symlink() or not path.is_file():
                        continue
                    old_enough = now - path.stat().st_mtime >= grace_seconds
                    if path.name.endswith(".part"):
                        if old_enough:
                            stray_partials.append(str(path))
                            if delete_orphans:
                                path.unlink(missing_ok=True)
                        continue
                    if str(path.resolve()) in referenced:
                        continue
                    if not old_enough:
                        too_new += 1
                        continue
                    orphans.append(str(path))
                    if delete_orphans:
                        path.unlink(missing_ok=True)
                        deleted.append(str(path))
    missing = sorted(evidence_id for key, evidence_id in referenced.items() if not Path(key).is_file())
    return {
        "orphan_objects": orphans, "deleted": deleted, "skipped_recent": too_new,
        "stale_partial_files": stray_partials, "referenced_but_missing": missing,
    }


def reconcile_s3(db, *, grace_seconds: int = 3600, delete_orphans: bool = False, now: float | None = None) -> dict:
    """Reconcile the configured S3 bucket/prefix without deleting unknown key layouts."""
    import satark_backend as backend
    import evidence_store

    now = time.time() if now is None else now
    bucket, prefix = evidence_store._config()
    references: dict[str, str] = {}
    invalid_references: list[dict] = []
    for evidence_id, key in db.execute(select(backend.Evidence.id, backend.Evidence.object_key)):
        if not str(key).startswith("s3://"):
            continue
        try:
            location = evidence_store.parse_location(str(key))
        except evidence_store.EvidenceStoreError:
            invalid_references.append({"evidence_id": str(evidence_id), "object_key": str(key)})
            continue
        references[location.uri()] = str(evidence_id)

    present: set[str] = set()
    orphan_objects: list[str] = []
    deleted: list[str] = []
    skipped_recent = 0
    unrecognized_objects: list[str] = []
    delete_failures: list[dict] = []

    for object_key, last_modified in evidence_store.list_objects():
        location = evidence_store.parse_location(object_key)
        relative = location.key[len(prefix):]
        parts = relative.split("/")
        if len(parts) != 3 or not all(UUID_RE.fullmatch(part) for part in parts):
            unrecognized_objects.append(object_key)
            continue
        present.add(object_key)
        if object_key in references:
            continue
        if isinstance(last_modified, datetime):
            modified = last_modified
            if modified.tzinfo is None:
                modified = modified.replace(tzinfo=timezone.utc)
            age = now - modified.timestamp()
        else:
            # Missing timestamps are treated as recent and are never deleted.
            age = -1
        if age < grace_seconds:
            skipped_recent += 1
            continue
        orphan_objects.append(object_key)
        if delete_orphans:
            try:
                evidence_store.delete_object_strict(object_key)
                deleted.append(object_key)
            except evidence_store.EvidenceStoreError as exc:
                delete_failures.append({"object_key": object_key, "error": str(exc)})

    missing = sorted(evidence_id for key, evidence_id in references.items() if key not in present)
    return {
        "bucket": bucket,
        "prefix": prefix,
        "orphan_objects": orphan_objects,
        "deleted": deleted,
        "skipped_recent": skipped_recent,
        "referenced_but_missing": missing,
        "invalid_references": invalid_references,
        "unrecognized_objects": unrecognized_objects,
        "delete_failures": delete_failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--grace-seconds", type=int, default=3600)
    parser.add_argument("--delete-orphans", action="store_true")
    args = parser.parse_args(argv)
    if args.grace_seconds < 0:
        parser.error("--grace-seconds must be non-negative")

    import satark_backend as backend
    import evidence_store

    with backend.SessionLocal() as db:
        filesystem_report = reconcile(
            db, Path(os.getenv("SATARK_EVIDENCE_DIR", "./data/evidence")),
            grace_seconds=args.grace_seconds, delete_orphans=args.delete_orphans,
        )
        report = {"filesystem": filesystem_report}
        if evidence_store.backend_name() == "s3":
            report["s3"] = reconcile_s3(db, grace_seconds=args.grace_seconds, delete_orphans=args.delete_orphans)
    print(json.dumps(report, indent=2))
    s3 = report.get("s3", {})
    failed = (
        filesystem_report["referenced_but_missing"]
        or s3.get("referenced_but_missing")
        or s3.get("invalid_references")
        or s3.get("unrecognized_objects")
        or s3.get("delete_failures")
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
