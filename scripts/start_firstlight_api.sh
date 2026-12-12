#!/bin/sh
set -eu

: "${SATARK_DATABASE_URL:?SATARK_DATABASE_URL must be the least-privilege runtime URL}"

if [ -n "${SATARK_MIGRATION_DATABASE_URL:-}" ]; then
  # Privileged credentials exist only in this short-lived startup shell. The
  # API process is launched after the variable is removed from its environment.
  SATARK_DATABASE_URL="$SATARK_MIGRATION_DATABASE_URL" python /app/scripts/harden_postgres_roles.py
  SATARK_DATABASE_URL="$SATARK_MIGRATION_DATABASE_URL" alembic upgrade head
  # Alembic may have created or replaced the SECURITY DEFINER RLS function.
  SATARK_DATABASE_URL="$SATARK_MIGRATION_DATABASE_URL" python /app/scripts/harden_postgres_roles.py
  unset SATARK_MIGRATION_DATABASE_URL
unset SATARK_WORKER_DB_PASSWORD
unset SATARK_INGEST_DB_PASSWORD
else
  # Never attempt PostgreSQL DDL with the API runtime credential.
  case "$SATARK_DATABASE_URL" in
    postgresql*)
      echo "SATARK_MIGRATION_DATABASE_URL is required for PostgreSQL startup." >&2
      exit 1
      ;;
  esac
  # Local SQLite development keeps the single-URL migration path.
  alembic upgrade head
fi

exec uvicorn firstlight_api:app --host 0.0.0.0 --port 8788 --proxy-headers \
  --forwarded-allow-ips="${SATARK_TRUSTED_PROXY_IPS:-*}"
