#!/usr/bin/env python3
"""Fail-closed configuration preflight for SATARK Track 1 acceptance.

This validates only operator-supplied configuration shape. It does NOT contact
PostgreSQL, a FIRSTLIGHT sensor, or production services, and it never prints secrets.
"""
from __future__ import annotations

import argparse
import os
import re
import sys
from urllib.parse import urlsplit

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$")

GROUPS = {
    "tenant": (
        "SATARK_TEST_POSTGRES_URL",
        "SATARK_TEST_USER_A_EMAIL", "SATARK_TEST_USER_A_PASSWORD", "SATARK_TEST_TENANT_A_ID",
        "SATARK_TEST_USER_B_EMAIL", "SATARK_TEST_USER_B_PASSWORD", "SATARK_TEST_TENANT_B_ID",
        "SATARK_TEST_VIEWER_EMAIL", "SATARK_TEST_VIEWER_PASSWORD", "SATARK_TEST_VIEWER_TENANT_ID",
    ),
    "response": (
        "FIRSTLIGHT_RESPONSE_ACCEPTANCE_ENABLED",
        "FIRSTLIGHT_RESPONSE_ACCEPTANCE_TENANT_ID",
        "FIRSTLIGHT_RESPONSE_ACCEPTANCE_CASE_ID",
    ),
    "production": ("SATARK_API_INTERNAL_URL", "SATARK_DATABASE_URL"),
}


def _postgres_url(value: str, name: str) -> tuple[str, str] | None:
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"postgresql", "postgresql+psycopg"} or not parsed.hostname or not parsed.path.strip("/"):
            return None
        return parsed.hostname.casefold(), parsed.path.strip("/").casefold()
    except ValueError:
        return None


def _https_origin(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        return parsed.scheme == "https" and bool(parsed.hostname) and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
    except ValueError:
        return False


def validate(mode: str, env: dict[str, str]) -> list[str]:
    errors: list[str] = []
    missing = [key for key in GROUPS[mode] if not env.get(key, "").strip()]
    if missing:
        errors.append("Missing required variables: " + ", ".join(missing))

    if mode == "tenant":
        test_db = _postgres_url(env.get("SATARK_TEST_POSTGRES_URL", "").strip(), "SATARK_TEST_POSTGRES_URL")
        if env.get("SATARK_TEST_POSTGRES_URL") and not test_db:
            errors.append("SATARK_TEST_POSTGRES_URL must be a PostgreSQL URL with a database name")
        production_db = _postgres_url(env.get("SATARK_DATABASE_URL", "").strip(), "SATARK_DATABASE_URL")
        if test_db and production_db and test_db == production_db:
            errors.append("Tenant tests must use an isolated database, not the configured production database")
        ids = [env.get(k, "").strip() for k in (
            "SATARK_TEST_TENANT_A_ID", "SATARK_TEST_TENANT_B_ID", "SATARK_TEST_VIEWER_TENANT_ID"
        )]
        if all(ids):
            if not all(UUID_RE.fullmatch(v) for v in ids):
                errors.append("All tenant IDs must be UUIDs")
            if len(set(ids)) != len(ids):
                errors.append("Tenant A, Tenant B, and viewer tenant IDs must be distinct")
        emails = [env.get(k, "").strip().casefold() for k in (
            "SATARK_TEST_USER_A_EMAIL", "SATARK_TEST_USER_B_EMAIL", "SATARK_TEST_VIEWER_EMAIL"
        )]
        if all(emails) and len(set(emails)) != len(emails):
            errors.append("The three test identities must use distinct email addresses")

    if mode == "response" and env.get("FIRSTLIGHT_RESPONSE_ACCEPTANCE_ENABLED", "").casefold() not in ("false", "0", "no", "disabled"):
        errors.append("Live response acceptance is intentionally disabled by this preflight; use a separately reviewed authorized lab procedure")

    if mode == "production":
        if env.get("SATARK_API_INTERNAL_URL") and not _https_origin(env["SATARK_API_INTERNAL_URL"].strip()):
            errors.append("SATARK_API_INTERNAL_URL must be a safe HTTPS URL without credentials, query, or fragment")
        if env.get("SATARK_DATABASE_URL") and not _postgres_url(env["SATARK_DATABASE_URL"].strip(), "SATARK_DATABASE_URL"):
            errors.append("SATARK_DATABASE_URL must be a PostgreSQL URL with a database name")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=tuple(GROUPS), help="configuration group to preflight")
    args = parser.parse_args()
    errors = validate(args.mode, dict(os.environ))
    if errors:
        print("NOT READY — configuration preflight failed (no secrets printed).")
        for error in errors:
            print("- " + error)
        print("This tool does not execute live tests or prove acceptance.")
        return 2
    print("CONFIGURATION SHAPE VALID — no live test was run and no acceptance gate has passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
