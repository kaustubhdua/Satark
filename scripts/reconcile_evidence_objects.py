#!/usr/bin/env python3
"""Reconcile the filesystem evidence store with the database.

Reports (and with --delete-orphans removes) objects that no committed evidence row
references, e.g. left behind by a crash between the object write and the database
commit. Objects younger than --grace-seconds are never touched because an in-flight
request may not have committed yet. Referenced objects are never deleted; evidence
rows whose object is missing are reported as an integrity problem.

Only the filesystem backend is supported. S3 reconciliation is NOT implemented.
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--grace-seconds", type=int, default=3600)
    parser.add_argument("--delete-orphans", action="store_true")
    args = parser.parse_args(argv)
    import satark_backend as backend

    if os.getenv("SATARK_EVIDENCE_BACKEND", "filesystem").lower() != "filesystem":
        print("only the filesystem evidence backend can be reconciled", file=sys.stderr)
        return 2
    with backend.SessionLocal() as db:
        report = reconcile(db, Path(os.getenv("SATARK_EVIDENCE_DIR", "./data/evidence")),
                           grace_seconds=args.grace_seconds, delete_orphans=args.delete_orphans)
    print(json.dumps(report, indent=2))
    return 1 if report["referenced_but_missing"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
