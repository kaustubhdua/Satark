#!/usr/bin/env python3
"""Re-encrypt stored FIRSTLIGHT sensor credentials with the active keyring key.

Configure FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS as comma-separated Fernet keys,
with the new active key first and every still-needed previous key after it.
Use a dedicated migration/admin database URL. Dry-run is the default; pass
--apply to persist the re-encryption. No credential material or sensor IDs are
written to stdout.
"""
from __future__ import annotations

import argparse
import os
import sys

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from satark_backend import NativeSensor


def configured_keyring() -> MultiFernet:
    raw = [part.strip() for part in os.getenv("FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS", "").split(",") if part.strip()]
    if len(raw) < 2:
        raise RuntimeError("Set FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS with the new active key first and at least one previous key.")
    try:
        return MultiFernet([Fernet(item.encode("ascii")) for item in raw])
    except (ValueError, UnicodeEncodeError):
        raise RuntimeError("FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS contains an invalid Fernet key.") from None


def rotate(database_url: str, *, apply: bool) -> tuple[int, int]:
    cipher = configured_keyring()
    active = cipher._fernets[0]
    engine = create_engine(database_url, pool_pre_ping=True)
    rotated = unchanged = 0
    try:
        with Session(engine) as db, db.begin():
            rows = db.scalars(select(NativeSensor).order_by(NativeSensor.id)).all()
            for row in rows:
                token = row.key_encrypted.encode("ascii")
                try:
                    active.decrypt(token)
                    unchanged += 1
                except InvalidToken:
                    # Decrypt with the retained keyring, then encrypt with active key.
                    replacement = cipher.rotate(token)
                    if apply:
                        row.key_encrypted = replacement.decode("ascii")
                    rotated += 1
            if not apply:
                db.rollback()
        return rotated, unchanged
    finally:
        engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="persist re-encrypted credentials; default is dry-run")
    args = parser.parse_args()
    database_url = os.getenv("SATARK_MIGRATION_DATABASE_URL", "").strip()
    if not database_url:
        print("SATARK_MIGRATION_DATABASE_URL is required; use the dedicated migration/admin role.", file=sys.stderr)
        return 2
    try:
        rotated, unchanged = rotate(database_url, apply=args.apply)
    except (RuntimeError, ValueError, InvalidToken) as exc:
        print(f"Sensor key rotation failed: {exc}", file=sys.stderr)
        return 1
    mode = "applied" if args.apply else "dry-run"
    print(f"{mode}: {rotated} sensor credentials require re-encryption; {unchanged} already use the active key.")
    if not args.apply:
        print("No database changes made. Re-run with --apply after verifying the active/previous key order.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
