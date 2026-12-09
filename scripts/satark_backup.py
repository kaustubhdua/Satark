"""Create, verify, and restore a SATARK database + private-evidence backup.

PostgreSQL dumps use an MVCC snapshot. Evidence objects are immutable, atomically
written before their metadata commits, and retained after ambiguous commit
outcomes; the later filesystem archive can contain harmless orphan objects but
must never omit an object referenced by the database snapshot. Preserve this
write-ordering invariant, or quiesce writers/use a coordinated filesystem
snapshot before changing evidence mutation semantics. Restic encrypts off-host.
"""
from __future__ import annotations

import argparse
from contextlib import closing
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url


def sha256_stream(handle) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: Path) -> str:
    with path.open("rb") as handle:
        return sha256_stream(handle)


def _pg_env(url) -> tuple[str, dict[str, str]]:
    env = os.environ.copy()
    env.pop("PGPASSWORD", None)
    if url.username:
        env["PGUSER"] = url.username
    if url.host:
        env["PGHOST"] = url.host
    if url.port:
        env["PGPORT"] = str(url.port)
    if url.database:
        env["PGDATABASE"] = url.database
    drivername = "postgresql" if url.drivername.startswith("postgresql") else url.drivername
    safe_url = str(url.set(drivername=drivername, password=None, username=url.username))
    return safe_url, env


@contextmanager
def _pg_auth_env(url):
    """Yield a private passfile for callers that explicitly need file-based libpq auth."""
    _, env = _pg_env(url)

    def escape_pgpass(value: str) -> str:
        return value.replace("\\", "\\\\").replace(":", "\\:")

    descriptor, filename = tempfile.mkstemp(prefix="satark-pgpass-")
    passfile = Path(filename)
    os.close(descriptor)
    try:
        os.chmod(passfile, 0o600)
        passfile.write_text(
            ":".join(escape_pgpass(value) for value in (
                url.host or "*", str(url.port or "*"), url.database or "*",
                url.username or "*", url.password or "",
            )) + "\n",
            encoding="utf-8",
        )
        env["PGPASSFILE"] = str(passfile)
        yield env
    finally:
        passfile.unlink(missing_ok=True)


def _sqlite_path(url) -> Path:
    if not url.database or url.database == ":memory:":
        raise ValueError("A file-backed SQLite database is required for backups.")
    raw_path = Path(url.database).expanduser()
    if raw_path.is_symlink():
        raise FileNotFoundError("The configured SQLite database file does not exist or is unsafe.")
    path = raw_path.resolve()
    if not path.is_file():
        raise FileNotFoundError("The configured SQLite database file does not exist or is unsafe.")
    return path


def _require_postgres_bypass_rls(database_url: str, operation: str) -> None:
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            allowed = connection.execute(text("""
                SELECT rolsuper OR rolbypassrls
                FROM pg_roles
                WHERE rolname = current_user
            """)).scalar()
        if not allowed:
            raise RuntimeError(
                f"PostgreSQL {operation} requires a superuser or BYPASSRLS-capable backup role; "
                "do not use the runtime API database credential."
            )
    finally:
        engine.dispose()


def _copy_database(database_url: str, destination: Path) -> str:
    url = make_url(database_url)
    if url.drivername.startswith("sqlite"):
        source = _sqlite_path(url)
        with closing(sqlite3.connect(f"file:{source}?mode=ro", uri=True)) as src:
            with src:
                with closing(sqlite3.connect(destination)) as dst:
                    with dst:
                        src.backup(dst)
        return "sqlite"
    if url.drivername.startswith("postgresql"):
        _require_postgres_bypass_rls(database_url, "backup")
        if not shutil.which("pg_dump"):
            raise RuntimeError("pg_dump is required to back up PostgreSQL.")
        command = ["pg_dump", "--format=custom", "--no-owner", "--no-acl", "--file", str(destination)]
        if url.host:
            command.extend(["--host", url.host])
        if url.port:
            command.extend(["--port", str(url.port)])
        if url.username:
            command.extend(["--username", url.username])
        command.extend(["--dbname", url.database])
        # libpq treats a missing PGPASSFILE differently from an empty one.
        # The backup helper creates a private, mode-0600 passfile so credentials
        # are never placed on the process command line or inherited as PGPASSWORD.
        # Credentials live only in a temporary mode-0600 libpq passfile.
        with _pg_auth_env(url) as auth_env:
            subprocess.run(command, env=auth_env, check=True, timeout=3600)
        return "postgresql"
    raise ValueError("Only SQLite and PostgreSQL SATARK databases are supported.")


def _archive_evidence(
    evidence_dir: Path, destination: Path, s3_objects: list[dict[str, Any]] | None = None
) -> None:
    raw_root = evidence_dir.expanduser()
    if raw_root.is_symlink():
        raise ValueError("Evidence directory must not be a symbolic link.")
    root = raw_root.resolve()
    if not root.exists():
        root.mkdir(parents=True, exist_ok=True)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Evidence directory must be a real directory.")
    with tarfile.open(destination, "w:gz") as archive:
        archived_names: set[str] = set()
        for item in sorted(root.rglob("*")):
            if item.is_symlink():
                raise ValueError(f"Evidence backup refuses symbolic links: {item.relative_to(root)}")
            if item.is_file():
                name = item.relative_to(root).as_posix()
                if name.startswith("_satark_s3_export/"):
                    raise ValueError("Filesystem evidence collides with the reserved S3 export namespace.")
                archive.add(item, arcname=name, recursive=False)
                archived_names.add(name)
        for item in s3_objects or []:
            name = item["archive_path"]
            if name in archived_names or not _safe_member_name(name):
                raise ValueError("S3 evidence export path is unsafe or duplicated.")
            staged_path = Path(item["staged_path"])
            if staged_path.is_symlink() or not staged_path.is_file():
                raise ValueError("Staged S3 evidence object is missing or unsafe.")
            archive.add(staged_path, arcname=name, recursive=False)
            archived_names.add(name)


def _copy_response_ledger(source_path: Path, destination: Path) -> bool:
    raw_path = source_path.expanduser()
    if raw_path.is_symlink():
        raise ValueError("FIRSTLIGHT response ledger must not be a symbolic link.")
    if not raw_path.exists():
        return False
    source = raw_path.resolve()
    if not source.is_file():
        raise ValueError("FIRSTLIGHT response ledger must be a regular file.")
    with closing(sqlite3.connect(f"file:{source}?mode=ro", uri=True)) as src:
        with src:
            with closing(sqlite3.connect(destination)) as dst:
                with dst:
                    src.backup(dst)
                    result = dst.execute("PRAGMA integrity_check").fetchone()
                    if not result or result[0] != "ok":
                        raise ValueError("FIRSTLIGHT response ledger failed SQLite integrity_check.")
    return True


def _validate_evidence_inventory(
    database_url: str, evidence_dir: Path, s3_export_dir: Path
) -> list[dict[str, Any]]:
    """Verify and export every database-referenced filesystem or S3 object.

    S3 evidence is copied into the encrypted backup archive under a canonical,
    tenant-scoped export path. Restore rebases those objects to the destination
    filesystem, so recovery does not require access to the original bucket.
    """
    raw_root = evidence_dir.expanduser()
    if raw_root.is_symlink():
        raise ValueError("Evidence directory must not be a symbolic link.")
    root = raw_root.resolve()
    s3_export_dir = s3_export_dir.resolve()
    s3_export_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            if "satark_evidence" not in inspect(connection).get_table_names():
                return []
            columns = {column["name"] for column in inspect(connection).get_columns("satark_evidence")}
            required = {"id", "object_key"}
            if not required.issubset(columns):
                raise ValueError("Evidence table is missing required id/object_key columns.")
            has_digest = "source_sha256" in columns
            has_tenant = "tenant_id" in columns
            has_case = "case_id" in columns
            selected = ["id", "object_key"]
            if has_tenant:
                selected.append("tenant_id")
            if has_case:
                selected.append("case_id")
            if has_digest:
                selected.append("source_sha256")
            rows = connection.execute(text(
                "SELECT " + ", ".join(selected) + " FROM satark_evidence"
            )).mappings().all()
        inventory: list[dict[str, Any]] = []
        for row in rows:
            evidence_id = row["id"]
            object_key = row["object_key"]
            tenant_id = row.get("tenant_id")
            case_id = row.get("case_id")
            expected = row.get("source_sha256")
            if not isinstance(object_key, str) or not object_key:
                raise ValueError("An evidence row has an invalid object key.")
            if object_key.startswith("s3://"):
                if not (has_tenant and has_case and has_digest):
                    raise ValueError("S3 evidence backup requires tenant_id, case_id and source_sha256 metadata.")
                import re as _re
                canonical_uuid = r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
                if not all(isinstance(value, str) and _re.fullmatch(canonical_uuid, value, _re.IGNORECASE)
                           for value in (evidence_id, tenant_id, case_id)):
                    raise ValueError("S3 evidence metadata contains a non-canonical identifier.")
                if not isinstance(expected, str) or not _re.fullmatch(r"[0-9a-f]{64}", expected):
                    raise ValueError("S3 evidence has an invalid SHA-256 digest.")
                try:
                    from evidence_store import get_object
                    raw = get_object(object_key)
                except Exception as exc:
                    raise RuntimeError("Unable to export an S3 evidence object; backup aborted.") from exc
                if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected):
                    raise ValueError("An S3 evidence object failed SHA-256 verification.")
                archive_path = f"_satark_s3_export/{tenant_id}/{case_id}/{evidence_id}"
                staged_path = (s3_export_dir / tenant_id / case_id / evidence_id).resolve()
                if s3_export_dir not in staged_path.parents:
                    raise ValueError("S3 evidence export path escaped its staging directory.")
                staged_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with staged_path.open("xb") as handle:
                    handle.write(raw)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(staged_path, 0o600)
                inventory.append({
                    "id": evidence_id, "tenant_id": tenant_id, "case_id": case_id,
                    "object_key": object_key, "backend": "s3",
                    "archive_path": archive_path, "staged_path": str(staged_path),
                    "sha256": expected, "size_bytes": len(raw),
                })
                continue
            candidate = Path(object_key).expanduser()
            if not candidate.is_absolute() or candidate.is_symlink():
                raise ValueError("An evidence object key is not a safe absolute filesystem path.")
            try:
                resolved = candidate.resolve(strict=True)
                resolved.relative_to(root)
            except (OSError, ValueError) as exc:
                raise ValueError("A referenced evidence object is missing or outside the configured evidence root.") from exc
            if not resolved.is_file():
                raise ValueError("A referenced evidence object is not a regular file.")
            actual = sha256_file(resolved)
            if expected is not None:
                if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
                    raise ValueError("A referenced evidence object has an invalid SHA-256 digest.")
                if not hmac.compare_digest(actual, expected):
                    raise ValueError("A referenced evidence object failed SHA-256 verification.")
            inventory.append({
                "id": evidence_id, "object_key": object_key, "backend": "filesystem",
                "archive_path": resolved.relative_to(root).as_posix(),
                "sha256": actual, "size_bytes": resolved.stat().st_size,
            })
        return inventory
    finally:
        engine.dispose()


def create_backup(output: Path, database_url: str, evidence_dir: Path, response_ledger_path: Path | None = None) -> dict[str, Any]:
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(f"Backup already exists: {output}")
    evidence_root = evidence_dir.expanduser().resolve()
    if output == evidence_root or evidence_root in output.parents:
        raise ValueError("Store the backup outside the live evidence directory.")
    with tempfile.TemporaryDirectory(prefix="satark-backup-") as temporary:
        work = Path(temporary)
        database_file = work / "database"
        database_kind = _copy_database(database_url, database_file)
        database_name = "database.sqlite" if database_kind == "sqlite" else "database.dump"
        database_file.rename(work / database_name)
        # The operator runbook requires writers to be quiesced during backup.
        # Validate the complete database-to-object mapping before archiving.
        evidence_inventory = _validate_evidence_inventory(database_url, evidence_dir, work / "s3-export")
        evidence_objects_verified = len(evidence_inventory)
        s3_objects = [item for item in evidence_inventory if item["backend"] == "s3"]
        evidence_file = work / "evidence.tar.gz"
        _archive_evidence(evidence_dir, evidence_file, s3_objects)
        ledger_source = response_ledger_path or (Path(os.environ["FIRSTLIGHT_RESPONSE_DB"]) if os.getenv("FIRSTLIGHT_RESPONSE_DB") else None)
        ledger_name = "firstlight-response.sqlite3"
        include_ledger = bool(ledger_source and _copy_response_ledger(ledger_source, work / ledger_name))
        files = {
            database_name: sha256_file(work / database_name),
            "evidence.tar.gz": sha256_file(evidence_file),
        }
        if include_ledger:
            files[ledger_name] = sha256_file(work / ledger_name)
        manifest = {
            "format": "satark-backup-v1",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "database_engine": database_kind,
            "evidence_root": str(evidence_root),
            "evidence_backend": (
                "mixed" if any(item["backend"] == "s3" for item in evidence_inventory)
                and any(item["backend"] == "filesystem" for item in evidence_inventory)
                else "s3" if any(item["backend"] == "s3" for item in evidence_inventory)
                else "filesystem"
            ),
            "evidence_objects_verified": evidence_objects_verified,
            "evidence_inventory": [
                {key: item[key] for key in ("id", "tenant_id", "case_id", "backend", "archive_path", "sha256", "size_bytes") if key in item}
                for item in evidence_inventory
            ],
            "files": files,
            "restore_note": "Restore only into an empty target database and evidence directory.",
        }
        manifest_file = work / "manifest.json"
        manifest_file.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary_output = output.with_name(output.name + ".tmp")
        temporary_output_created = False
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(str(temporary_output), flags, 0o600)
            temporary_output_created = True
            with os.fdopen(descriptor, "wb") as archive_handle:
                with tarfile.open(fileobj=archive_handle, mode="w:gz") as archive:
                    archive_names = [database_name, "evidence.tar.gz"]
                    if include_ledger:
                        archive_names.append(ledger_name)
                    archive_names.append("manifest.json")
                    for name in archive_names:
                        archive.add(work / name, arcname=name, recursive=False)
                archive_handle.flush()
                os.fsync(archive_handle.fileno())
            # Hard-link creation is atomic and refuses to overwrite an existing
            # destination. Both files live in the same directory/filesystem.
            os.link(temporary_output, output)
            temporary_output.unlink()
            if os.name != "nt":
                directory_fd = os.open(str(output.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            if temporary_output_created and temporary_output.exists():
                temporary_output.unlink()
        return manifest


def _safe_member_name(name: str) -> bool:
    # Archives may be verified on a different OS than the one that created
    # them. Reject both POSIX and Windows path semantics, including drive
    # prefixes, UNC paths, backslash traversal and NTFS alternate data streams.
    if not isinstance(name, str) or not name or "\\" in name or "\x00" in name or ":" in name:
        return False
    path = PurePosixPath(name)
    windows_path = PureWindowsPath(name)
    return (
        not path.is_absolute()
        and not windows_path.is_absolute()
        and not windows_path.drive
        and all(part not in {"", ".", ".."} for part in path.parts)
    )


def _verify_evidence_inventory(evidence_archive_path: Path, inventory: list[dict[str, Any]]) -> None:
    """Verify each manifest-listed evidence object inside the nested evidence archive."""
    expected: dict[str, dict[str, Any]] = {}
    for item in inventory:
        if not isinstance(item, dict):
            raise ValueError("Backup evidence inventory contains an invalid entry.")
        name = item.get("archive_path")
        digest = item.get("sha256")
        size = item.get("size_bytes")
        if not isinstance(name, str) or not _safe_member_name(name):
            raise ValueError("Backup evidence inventory contains an unsafe archive path.")
        if name in expected or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("Backup evidence inventory contains duplicate paths or invalid digests.")
        if not isinstance(size, int) or size < 0:
            raise ValueError("Backup evidence inventory contains an invalid object size.")
        expected[name] = item
    with tarfile.open(evidence_archive_path, "r:gz") as archive:
        members = archive.getmembers()
        if any(not member.isfile() or not _safe_member_name(member.name) for member in members):
            raise ValueError("Evidence archive contains an unsafe or unsupported entry.")
        by_name = {member.name: member for member in members}
        if len(by_name) != len(members):
            raise ValueError("Evidence archive contains duplicate paths.")
        for name, item in expected.items():
            member = by_name.get(name)
            if member is None or member.size != item["size_bytes"]:
                raise ValueError("A manifest-listed evidence object is missing or has the wrong size.")
            handle = archive.extractfile(member)
            if handle is None or not hmac.compare_digest(sha256_stream(handle), item["sha256"]):
                raise ValueError("A manifest-listed evidence object failed SHA-256 verification.")


def verify_backup(archive_path: Path) -> dict[str, Any]:
    expected_names = {"manifest.json", "evidence.tar.gz"}
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
        if any(not member.isfile() or not _safe_member_name(member.name) for member in members):
            raise ValueError("Backup contains an unsafe or unsupported archive member.")
        by_name = {member.name: member for member in members}
        if len(by_name) != len(members) or not expected_names.issubset(by_name):
            raise ValueError("Backup is missing required files or contains duplicate paths.")
        if "database.sqlite" in by_name:
            database_name = "database.sqlite"
        elif "database.dump" in by_name:
            database_name = "database.dump"
        else:
            raise ValueError("Backup database file is missing.")
        optional_ledger = {"firstlight-response.sqlite3"} if "firstlight-response.sqlite3" in by_name else set()
        if set(by_name) != expected_names | {database_name} | optional_ledger:
            raise ValueError("Backup contains unexpected files.")
        manifest_raw = archive.extractfile(by_name["manifest.json"])
        if manifest_raw is None:
            raise ValueError("Backup manifest cannot be read.")
        manifest = json.loads(manifest_raw.read().decode("utf-8"))
        if manifest.get("format") != "satark-backup-v1":
            raise ValueError("Unsupported SATARK backup format.")
        if manifest.get("database_engine") not in {"sqlite", "postgresql"}:
            raise ValueError("Unsupported database engine in backup.")
        evidence_root = manifest.get("evidence_root")
        if evidence_root is not None and (not isinstance(evidence_root, str) or not Path(evidence_root).is_absolute()):
            raise ValueError("Backup evidence root is invalid.")
        if (manifest["database_engine"] == "sqlite") != (database_name == "database.sqlite"):
            raise ValueError("Backup database file does not match its manifest.")
        expected_files = {database_name, "evidence.tar.gz"} | optional_ledger
        if set(manifest.get("files", {})) != expected_files:
            raise ValueError("Backup manifest file inventory is invalid.")
        for name in sorted(expected_files):
            source = archive.extractfile(by_name[name])
            if source is None:
                raise ValueError(f"Backup file cannot be read: {name}")
            digest = sha256_stream(source)
            if not hmac.compare_digest(digest, manifest["files"][name]):
                raise ValueError(f"Backup checksum mismatch: {name}")
        inventory = manifest.get("evidence_inventory")
        if inventory is not None:
            if not isinstance(inventory, list) or manifest.get("evidence_objects_verified") != len(inventory):
                raise ValueError("Backup evidence inventory count is invalid.")
            with tempfile.TemporaryDirectory(prefix="satark-verify-evidence-") as temporary:
                nested = Path(temporary) / "evidence.tar.gz"
                source = archive.extractfile(by_name["evidence.tar.gz"])
                if source is None:
                    raise ValueError("Backup evidence archive cannot be read.")
                with nested.open("xb") as handle:
                    shutil.copyfileobj(source, handle)
                _verify_evidence_inventory(nested, inventory)
        return manifest


def _extract_evidence_archive(archive_path: Path, destination: Path) -> None:
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(destination, 0o700)
    with tarfile.open(archive_path, "r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile() or not _safe_member_name(member.name):
                raise ValueError("Evidence archive contains an unsafe or unsupported entry.")
            target = (destination / member.name).resolve()
            if destination.resolve() not in target.parents:
                raise ValueError("Evidence archive path escapes its destination.")
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(target.parent, 0o700)
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("Evidence archive entry cannot be read.")
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(target, flags, 0o600)
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    shutil.copyfileobj(source, handle)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.chmod(target, 0o600)
            except Exception:
                target.unlink(missing_ok=True)
                raise


def _infer_evidence_root(database_url: str) -> Path | None:
    """Infer the original evidence root for older v1 archives without metadata."""
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            if "satark_evidence" not in inspect(connection).get_table_names():
                return None
            rows = connection.execute(text(
                "SELECT tenant_id, case_id, object_key FROM satark_evidence"
            )).all()
        roots: set[Path] = set()
        for tenant_id, case_id, object_key in rows:
            if isinstance(object_key, str) and object_key.startswith("s3://"):
                continue
            path = Path(object_key)
            if not path.is_absolute():
                raise ValueError("Backup contains a non-absolute evidence object key.")
            parts = path.parts
            matches = [
                index for index in range(len(parts) - 1)
                if parts[index] == tenant_id and parts[index + 1] == case_id
            ]
            if len(matches) != 1:
                raise ValueError("Cannot infer the source evidence root from a stored object key.")
            roots.add(Path(*parts[:matches[0]]))
        if not roots:
            return None
        if len(roots) != 1:
            raise ValueError("Backup evidence rows reference more than one evidence root.")
        return next(iter(roots))
    finally:
        engine.dispose()


def _rebase_evidence_paths(database_url: str, source_root: Path | None, target_root: Path) -> int:
    """Rewrite filesystem keys and exported S3 objects after restore."""
    if source_root is None:
        source_root = _infer_evidence_root(database_url)
    target_root = target_root.resolve()
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.begin() as connection:
            if "satark_evidence" not in inspect(connection).get_table_names():
                return 0
            columns = {column["name"] for column in inspect(connection).get_columns("satark_evidence")}
            selected = ["id", "object_key"]
            if "tenant_id" in columns:
                selected.append("tenant_id")
            if "case_id" in columns:
                selected.append("case_id")
            rows = connection.execute(text(
                "SELECT " + ", ".join(selected) + " FROM satark_evidence"
            )).mappings().all()
            updated = 0
            for row in rows:
                object_key = row["object_key"]
                if isinstance(object_key, str) and object_key.startswith("s3://"):
                    tenant_id, case_id = row.get("tenant_id"), row.get("case_id")
                    if not tenant_id or not case_id:
                        raise ValueError("Cannot restore S3 evidence without tenant and case identifiers.")
                    rebased = (target_root / "_satark_s3_export" / tenant_id / case_id / row["id"]).resolve()
                else:
                    if source_root is None:
                        raise ValueError("Cannot infer the source evidence root for filesystem evidence.")
                    original = Path(object_key)
                    try:
                        relative = original.relative_to(source_root.resolve())
                    except ValueError as exc:
                        raise ValueError("An evidence object key is outside the backup evidence root.") from exc
                    rebased = (target_root / relative).resolve()
                if target_root not in rebased.parents or not rebased.is_file():
                    raise ValueError("A restored evidence object is missing or escapes its target root.")
                connection.execute(text(
                    "UPDATE satark_evidence SET object_key = :object_key WHERE id = :evidence_id"
                ), {"object_key": str(rebased), "evidence_id": row["id"]})
                updated += 1
            return updated
    finally:
        engine.dispose()


def _harden_restored_postgres_runtime_access(database_url: str) -> None:
    """Re-establish runtime grants and a non-bypass SECURITY DEFINER owner after pg_restore.

    pg_restore --no-owner creates restored objects as the backup connection role.
    The API must still use its separate DML-only identity, and the tenant lookup
    function must never execute as the BYPASSRLS backup role.
    """
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        if engine.dialect.name != "postgresql":
            return
        with engine.begin() as connection:
            roles = {
                row[0]: {"login": bool(row[1]), "superuser": bool(row[2]), "bypassrls": bool(row[3])}
                for row in connection.execute(text("""
                    SELECT rolname, rolcanlogin, rolsuper, rolbypassrls
                    FROM pg_roles
                    WHERE rolname IN ('satark_runtime', 'satark_rls_definer')
                """)).all()
            }
            runtime = roles.get("satark_runtime")
            definer = roles.get("satark_rls_definer")
            if runtime is None or runtime["superuser"] or runtime["bypassrls"] or not runtime["login"]:
                raise RuntimeError("Restored database is missing a safe satark_runtime login role.")
            if definer is None or definer["login"] or definer["superuser"] or definer["bypassrls"]:
                raise RuntimeError("Restored database is missing the safe NOLOGIN satark_rls_definer role.")

            unsafe_runtime_ddl = connection.execute(text("""
                SELECT
                    has_schema_privilege('satark_runtime', 'public', 'CREATE'),
                    has_database_privilege('satark_runtime', current_database(), 'CREATE')
            """)).one()
            if bool(unsafe_runtime_ddl[0]) or bool(unsafe_runtime_ddl[1]):
                raise RuntimeError("Restored satark_runtime unexpectedly has PostgreSQL DDL privileges.")
            connection.execute(text(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO satark_runtime"
            ))
            connection.execute(text(
                "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO satark_runtime"
            ))
            connection.execute(text("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO satark_runtime"))

            membership_table = connection.execute(text(
                "SELECT to_regclass('public.satark_memberships')"
            )).scalar_one_or_none()
            tenant_access_function = connection.execute(text(
                "SELECT to_regprocedure('public.satark_has_tenant_access(character varying)')"
            )).scalar_one_or_none()
            if tenant_access_function is not None and membership_table is None:
                raise RuntimeError("Restored tenant access function has no membership table.")
            # The backup identity cannot safely grant schema CREATE to the
            # SECURITY DEFINER owner. The privileged API startup hardener does
            # that narrowly, transfers function ownership, then revokes CREATE
            # before uvicorn starts. Readiness remains closed until that runs.
    finally:
        engine.dispose()


def _assert_postgres_target_empty(database_url: str) -> None:
    """Refuse to restore into a database that already contains application objects."""
    engine = create_engine(database_url, pool_pre_ping=True)
    try:
        with engine.connect() as connection:
            occupied = connection.execute(text("""
                SELECT
                    EXISTS (
                        SELECT 1
                        FROM pg_class AS relation
                        JOIN pg_namespace AS namespace ON namespace.oid = relation.relnamespace
                        WHERE namespace.nspname = 'public'
                          AND relation.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM pg_proc AS proc_row
                        JOIN pg_namespace AS nsp ON nsp.oid = proc_row.pronamespace
                        WHERE nsp.nspname = 'public'
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM pg_type AS type_row
                        JOIN pg_namespace AS nsp ON nsp.oid = type_row.typnamespace
                        WHERE nsp.nspname = 'public'
                          AND type_row.typtype IN ('c', 'd', 'e', 'm', 'r')
                    )
                    OR EXISTS (
                        SELECT 1
                        FROM pg_namespace
                        WHERE nspname NOT IN ('public', 'pg_catalog', 'information_schema')
                          AND nspname NOT LIKE 'pg_toast%'
                          AND nspname NOT LIKE 'pg_temp_%'
                    )
            """)).scalar_one()
        if occupied:
            raise FileExistsError("Target PostgreSQL database must be empty before restore.")
    finally:
        engine.dispose()


def restore_backup(
    archive_path: Path,
    target_database_url: str,
    target_evidence_dir: Path,
    target_response_ledger_path: Path | None = None,
) -> dict[str, Any]:
    manifest = verify_backup(archive_path)
    raw_evidence_target = target_evidence_dir.expanduser()
    if raw_evidence_target.is_symlink():
        raise ValueError("Target evidence directory must not be a symbolic link.")
    target_evidence_dir = raw_evidence_target.resolve()
    if target_evidence_dir.exists() and (not target_evidence_dir.is_dir() or any(target_evidence_dir.iterdir())):
        raise FileExistsError("Target evidence directory must be empty.")
    target_evidence_dir.parent.mkdir(parents=True, exist_ok=True)
    ledger_in_archive = "firstlight-response.sqlite3" in manifest.get("files", {})
    response_target = target_response_ledger_path or (Path(os.environ["FIRSTLIGHT_RESPONSE_DB"]) if os.getenv("FIRSTLIGHT_RESPONSE_DB") else None)
    if ledger_in_archive:
        if response_target is None:
            raise ValueError("Backup contains a FIRSTLIGHT response ledger; provide --response-ledger or set FIRSTLIGHT_RESPONSE_DB.")
        if response_target.expanduser().is_symlink() or response_target.expanduser().exists():
            raise FileExistsError("Target FIRSTLIGHT response ledger must not already exist.")
        response_target = response_target.expanduser().resolve()
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(response_target) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                raise FileExistsError(f"Target FIRSTLIGHT response ledger sidecar must be absent: {sidecar}")
        response_target.parent.mkdir(parents=True, exist_ok=True)
        ledger_temporary = response_target.with_name(response_target.name + ".satark-restore.tmp")
        if ledger_temporary.exists() or ledger_temporary.is_symlink():
            raise FileExistsError("Temporary FIRSTLIGHT response ledger path already exists.")
        # Verify hard-link installation is supported before restoring the DB.
        descriptor, probe_name = tempfile.mkstemp(prefix=".satark-link-probe-", dir=response_target.parent)
        os.close(descriptor)
        probe = Path(probe_name)
        probe_link = probe.with_name(probe.name + ".link")
        probe_link_created = False
        try:
            os.link(probe, probe_link)
            probe_link_created = True
        finally:
            probe.unlink(missing_ok=True)
            if probe_link_created:
                probe_link.unlink(missing_ok=True)
    target_url = make_url(target_database_url)
    if manifest["database_engine"] == "sqlite":
        target_db = _sqlite_target_path(target_url)
        if target_db.exists():
            raise FileExistsError("Target SQLite database already exists.")
    else:
        if not target_url.drivername.startswith("postgresql"):
            raise ValueError("A PostgreSQL backup requires a PostgreSQL target URL.")
        _require_postgres_bypass_rls(target_database_url, "restore")
        _assert_postgres_target_empty(target_database_url)
        if not shutil.which("pg_restore"):
            raise RuntimeError("pg_restore is required to restore PostgreSQL.")
        target_db = None

    target_evidence_dir.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="satark-restore-", dir=target_evidence_dir.parent) as temporary:
        work = Path(temporary)
        with tarfile.open(archive_path, "r:gz") as archive:
            restore_names = ["database.sqlite" if manifest["database_engine"] == "sqlite" else "database.dump", "evidence.tar.gz"]
            if ledger_in_archive:
                restore_names.append("firstlight-response.sqlite3")
            for name in restore_names:
                source = archive.extractfile(name)
                if source is None:
                    raise ValueError(f"Backup file cannot be read: {name}")
                with (work / name).open("xb") as handle:
                    shutil.copyfileobj(source, handle)
                os.chmod(work / name, 0o600)
        staged_evidence = work / "evidence"
        _extract_evidence_archive(work / "evidence.tar.gz", staged_evidence)
        if manifest["database_engine"] == "sqlite":
            target_db.parent.mkdir(parents=True, exist_ok=True)
            staged_db = target_db.with_name(target_db.name + ".satark-restore.tmp")
            descriptor = os.open(
                str(staged_db),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                with os.fdopen(descriptor, "wb") as handle, (work / "database.sqlite").open("rb") as source:
                    shutil.copyfileobj(source, handle)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.link(staged_db, target_db)
            finally:
                staged_db.unlink(missing_ok=True)
            os.chmod(target_db, 0o600)
            if os.name != "nt":
                directory_fd = os.open(str(target_db.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        else:
            command = ["pg_restore", "--exit-on-error", "--no-owner", "--no-acl"]
            if target_url.host:
                command.extend(["--host", target_url.host])
            if target_url.port:
                command.extend(["--port", str(target_url.port)])
            if target_url.username:
                command.extend(["--username", target_url.username])
            command.extend(["--dbname", target_url.database, str(work / "database.dump")])
            with _pg_auth_env(target_url) as auth_env:
                subprocess.run(command, env=auth_env, check=True, timeout=3600)
        if target_evidence_dir.exists():
            target_evidence_dir.rmdir()
        os.replace(staged_evidence, target_evidence_dir)
        if ledger_in_archive and response_target is not None:
            response_target = response_target.expanduser().resolve()
            response_target.parent.mkdir(parents=True, exist_ok=True)
            staged_ledger = work / "firstlight-response.sqlite3"
            with closing(sqlite3.connect(f"file:{staged_ledger}?mode=ro", uri=True)) as ledger_db:
                with ledger_db:
                    integrity = ledger_db.execute("PRAGMA integrity_check").fetchone()
                    if not integrity or integrity[0] != "ok":
                        raise ValueError("Restored FIRSTLIGHT response ledger failed integrity_check.")
            descriptor = os.open(
                str(ledger_temporary),
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                with os.fdopen(descriptor, "wb") as handle, staged_ledger.open("rb") as source:
                    shutil.copyfileobj(source, handle)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.link(ledger_temporary, response_target)
            finally:
                ledger_temporary.unlink(missing_ok=True)
            os.chmod(response_target, 0o600)
            if os.name != "nt":
                directory_fd = os.open(str(response_target.parent), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
    source_root_value = manifest.get("evidence_root")
    source_root = Path(source_root_value) if source_root_value else None
    manifest["evidence_objects_rebased"] = _rebase_evidence_paths(
        target_database_url, source_root, target_evidence_dir
    )
    if manifest["database_engine"] == "postgresql":
        _harden_restored_postgres_runtime_access(target_database_url)
    # Rebase and restore runtime grants while the restore credential still owns
    # the restored objects and retains BYPASSRLS. The API role receives DML only;
    # the SECURITY DEFINER function is transferred to its dedicated NOLOGIN owner.
    return manifest


def _sqlite_target_path(url) -> Path:
    if not url.drivername.startswith("sqlite") or not url.database or url.database == ":memory:":
        raise ValueError("A file-backed SQLite target URL is required.")
    raw_path = Path(url.database).expanduser()
    if raw_path.is_symlink():
        raise ValueError("Target SQLite database must not be a symbolic link.")
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(raw_path) + suffix)
        if sidecar.exists() or sidecar.is_symlink():
            raise FileExistsError(f"Target SQLite database sidecar must be absent: {sidecar}")
    return raw_path.resolve()


def main() -> int:
    parser = argparse.ArgumentParser(description="SATARK backup, verification, and restore utility")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="Create a database + evidence backup")
    create.add_argument("--output", type=Path, required=True)
    verify = commands.add_parser("verify", help="Verify backup archive checksums")
    verify.add_argument("archive", type=Path)
    restore = commands.add_parser("restore", help="Restore into an empty database and evidence directory")
    restore.add_argument("archive", type=Path)
    restore.add_argument("--database-url", default=os.getenv("SATARK_BACKUP_DATABASE_URL") or os.getenv("SATARK_DATABASE_URL", ""))
    restore.add_argument("--evidence-dir", type=Path, default=Path(os.getenv("SATARK_EVIDENCE_DIR", "./data/evidence")))
    restore.add_argument("--response-ledger", type=Path, default=Path(os.environ["FIRSTLIGHT_RESPONSE_DB"]) if os.getenv("FIRSTLIGHT_RESPONSE_DB") else None)
    args = parser.parse_args()
    try:
        if args.command == "create":
            manifest = create_backup(
                args.output,
                os.getenv("SATARK_BACKUP_DATABASE_URL") or os.getenv("SATARK_DATABASE_URL", ""),
                Path(os.getenv("SATARK_EVIDENCE_DIR", "./data/evidence")),
            )
            print(json.dumps({"status": "created", "output": str(args.output), "manifest": manifest}, indent=2))
        elif args.command == "verify":
            print(json.dumps({"status": "verified", "manifest": verify_backup(args.archive)}, indent=2))
        else:
            if not args.database_url:
                raise ValueError("Set SATARK_DATABASE_URL or pass --database-url.")
            manifest = restore_backup(args.archive, args.database_url, args.evidence_dir, args.response_ledger)
            print(json.dumps({"status": "restored", "manifest": manifest}, indent=2))
        return 0
    except Exception as exc:
        print(f"SATARK backup operation failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
