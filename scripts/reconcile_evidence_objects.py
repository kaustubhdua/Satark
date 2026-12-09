#!/usr/bin/env python3
"""Reconcile the filesystem evidence store with the database.

Reports (and with --delete-orphans removes) objects that no committed evidence row
references, e.g. left behind by a crash between the object write and the database
commit. Objects younger than --grace-seconds are never touched because an in-flight
request may not have committed yet. Referenced objects are never deleted; evidence
rows whose object is missing are reported as an integrity problem.

Both backends are supported. For S3 the bucket and prefix come from SATARK_S3_*
and the object's LastModified time is used for the grace period. Run it with
credentials that may list and delete only that prefix; the default is report-only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

from sqlalchemy import select

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def reconcile(db, root: Path, *, grace_seconds: int = 3600, delete_orphans: bool = False, now: float | None = None) -> dict:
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
    """Compare the configured S3 prefix with committed evidence rows."""
    import evidence_store
    import satark_backend as backend

    now = time.time() if now is None else now
    referenced = {
        key: evidence_id
        for evidence_id, key in db.execute(select(backend.Evidence.id, backend.Evidence.object_key))
        if evidence_store.is_s3_key(str(key))
    }
    bucket, prefix = evidence_store._config()
    in_scope = {key: evidence_id for key, evidence_id in referenced.items()
                if key.startswith(f"s3://{bucket}/{prefix}")}
    listed = evidence_store.list_objects()
    listed_keys = {key for key, _ in listed}
    orphans, deleted, too_new = [], [], 0
    client = evidence_store.client_factory() if delete_orphans else None
    for key, modified in listed:
        if key in in_scope:
            continue
        tail = key[len(f"s3://{bucket}/{prefix}"):].split("/")
        if len(tail) != 3 or not all(UUID_RE.fullmatch(part) for part in tail):
            continue  # not an evidence object this system wrote
        modified_ts = modified.timestamp() if hasattr(modified, "timestamp") else float(modified)
        if now - modified_ts < grace_seconds:
            too_new += 1
            continue
        orphans.append(key)
        if delete_orphans:
            location = evidence_store.parse_location(key)
            client.delete_object(Bucket=location.bucket, Key=location.key)
            deleted.append(key)
    missing = sorted(evidence_id for key, evidence_id in in_scope.items() if key not in listed_keys)
    return {
        "orphan_objects": orphans, "deleted": deleted, "skipped_recent": too_new,
        "stale_partial_files": [], "referenced_but_missing": missing,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--grace-seconds", type=int, default=3600)
    parser.add_argument("--delete-orphans", action="store_true")
    args = parser.parse_args(argv)
    import satark_backend as backend

    selected = os.getenv("SATARK_EVIDENCE_BACKEND", "filesystem").lower()
    if selected not in {"filesystem", "s3"}:
        print("SATARK_EVIDENCE_BACKEND must be filesystem or s3", file=sys.stderr)
        return 2
    with backend.SessionLocal() as db:
        if selected == "s3":
            report = reconcile_s3(db, grace_seconds=args.grace_seconds, delete_orphans=args.delete_orphans)
        else:
            report = reconcile(db, Path(os.getenv("SATARK_EVIDENCE_DIR", "./data/evidence")),
                               grace_seconds=args.grace_seconds, delete_orphans=args.delete_orphans)
    print(json.dumps(report, indent=2))
    return 1 if report["referenced_but_missing"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
