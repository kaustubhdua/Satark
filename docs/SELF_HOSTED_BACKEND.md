# SATARK self-hosted backend

## Goal

The application backend is owned by SATARK. It does not require Supabase Auth, PostgREST, Supabase Storage, Supabase RPC, a Supabase project URL, or a Supabase key.

## Components

- **FastAPI** serves authenticated application APIs.
- **SQLAlchemy 2.x** maps users, opaque sessions, workspaces, memberships, cases, notes, evidence, findings, reports, case tasks, approvals, audit events, and durable investigation jobs.
- **Argon2id** hashes passwords; session tokens are random opaque values and only their SHA-256 digests are stored. Near-expiry cookie sessions rotate atomically and previous tokens are revoked.
- **Alembic** applies versioned schema migrations.
- **Private evidence storage** supports a filesystem volume or an S3-compatible object store. The API verifies each download against the recorded SHA-256; evidence metadata stays in PostgreSQL.
- **FIRSTLIGHT worker** claims jobs from the same database, enforces bounded evidence/result sizes, persists findings and reports, and records completion in the audit chain.
- **Next.js** proxies same-origin `/api/*` requests to the private FastAPI service. Database credentials are never exposed to the browser.

## Local setup

Requirements: Docker Compose.

~~~bash
cp .env.example .env
docker compose -f docker-compose.local.yml up --build
~~~

Open `http://localhost:3000`. The default local Compose stack uses SQLite and a named `satark_data` volume for the database and evidence objects. It starts without Ollama; deterministic analysis and FIRSTLIGHT rules work without an AI model. To opt into local model inference, start the optional AI profile with `docker compose -f docker-compose.local.yml --profile ai up --build`. The Ollama model is then available inside the Compose network. No hosted AI API key is required.

## Multi-instance deployment

Set `SATARK_DATABASE_URL` to the PostgreSQL connection string for the `satark_runtime` API role. It is DML-only: no schema/database CREATE, no TEMP, no role memberships, no superuser/BYPASSRLS or inherited admin attributes.

Set independent `SATARK_WORKER_DB_PASSWORD` and `SATARK_INGEST_DB_PASSWORD` values (at least 32 random characters), plus their matching connection URLs. The `satark_worker` role is reserved for the investigation queue worker: it can claim/update queue rows across tenants, but tenant content remains subject to RLS and the requesting actor context. The queue policy checks PostgreSQL `current_user = 'satark_worker'`; a user-settable `satark.worker` GUC is never an authorization bypass. The `satark_ingest` role is reserved for Wazuh ingestion and can access only tenant-scoped memberships, cases, evidence, ingestion checkpoints and audit rows; it cannot read authentication, investigation-job, findings or reports tables. Both worker roles are non-bypass, non-inheriting, have no role memberships, and cannot create schema objects or temporary tables.

Set `SATARK_MIGRATION_DATABASE_URL` to a separate privileged PostgreSQL administrator connection. The startup script uses it to harden all application roles and apply Alembic migrations, then unsets it before launching the API process. Set `SATARK_BACKUP_DATABASE_URL` to the separate `satark_backup` role, which alone has `BYPASSRLS` and the DDL/TEMP privileges required for backup/restore. The internal `satark_rls_definer` role is NOLOGIN, non-bypass and owns only the SECURITY DEFINER membership lookup function; it reads membership rows under the caller's RLS context and pins `search_path` to trusted schemas. Never reuse migration or backup credentials as runtime credentials.

~~~text
SATARK_DATABASE_URL=postgresql+psycopg://satark_runtime:REDACTED@db.internal:5432/satark
SATARK_WORKER_DATABASE_URL=postgresql+psycopg://satark_worker:REDACTED@db.internal:5432/satark
SATARK_INGEST_DATABASE_URL=postgresql+psycopg://satark_ingest:REDACTED@db.internal:5432/satark
SATARK_MIGRATION_DATABASE_URL=postgresql+psycopg://satark_admin:REDACTED@db.internal:5432/satark
SATARK_BACKUP_DATABASE_URL=postgresql+psycopg://satark_backup:REDACTED@db.internal:5432/satark
~~~

For filesystem evidence, mount a private durable volume at `SATARK_EVIDENCE_DIR` and share it between the API and workers. For S3-compatible storage, set `SATARK_EVIDENCE_BACKEND=s3`, `SATARK_S3_BUCKET`, `SATARK_S3_PREFIX`, and any endpoint/region/encryption settings. Pass static AWS credentials through the optional gitignored per-service files under `./secrets/` (`aws-api.env`, `aws-evidence-read.env`, `aws-evidence-write.env`, `aws-backup.env`); prefer workload identity when available. The backup, API and investigation worker receive the same object-store configuration. The filesystem must not be exposed by a public static route.

Use separate IAM identities/policies where possible:
- API: `GetObject`, `PutObject`, `DeleteObject` on the configured evidence prefix.
- Investigation worker: `GetObject` only.
- Backup: `GetObject` on evidence objects plus the Restic repository permissions required for its backup bucket/prefix.
- With SSE-KMS, grant only the required KMS encrypt/data-key permissions to writers and decrypt permissions to readers.

Compose reads the optional per-service credential files only when present; otherwise the AWS SDK can use the host/container workload identity. Never use one broad administrator credential for every service. POSIX storage is written with 0700 directories and 0600 files. On Windows, writes apply and verify a protected ACL for the service SID, SYSTEM, and Administrators; storage fails closed if `icacls` cannot establish that ACL or a broader principal remains. Set `SATARK_EVIDENCE_WINDOWS_SID` to the common service SID when the API and worker need to run under a dedicated Windows service identity. Use a managed secret store for database credentials. Configure TLS to PostgreSQL, least-privilege database roles, backups, restore drills, retention/deletion, and monitoring.

SQLite is intended for local development and single-host use, not horizontally scaled production. PostgreSQL is required for multiple API/worker instances because queue claims, Wazuh checkpoint writes and tenant audit appends use transactional row/advisory locks. `/api/health/storage` fails closed unless the expected Alembic revision, forced tenant RLS policies, role attributes, role memberships and exact worker grants are safe.

## Authentication and authorization

- Passwords are hashed using Argon2id; plaintext passwords are never stored.
- Session tokens are generated with a cryptographically secure random generator, stored as SHA-256 digests, and delivered in HttpOnly, SameSite=Lax cookies.
- Session expiry and revocation are checked on every authenticated request. Near-expiry sessions rotate through a one-time atomic refresh endpoint; old session tokens are revoked. Rotated-token reuse revokes the entire session family, while a new login creates an independent family.
- Failed sign-ins are counted in SATARK's database by a one-way email key; ten failures in a 15-minute window trigger a 15-minute cooldown. Password-reset delivery is capped per account.
- Cookie-authenticated mutations validate both the Origin host and scheme. Empty bearer headers cannot bypass cookie CSRF checks.
- Password recovery uses single-use, 30-minute SHA-256-digested tokens, invalidates prior reset links, and revokes all sessions after a successful reset.
- Email verification is opt-in with `SATARK_REQUIRE_EMAIL_VERIFICATION=true`. When enabled, signup does not issue a session until a single-use, 30-minute verification token is confirmed. Existing accounts are grandfathered by the migration using their original creation timestamp. SMTP delivery and `SATARK_PUBLIC_BASE_URL` must be configured before enabling the setting. The browser supports verification completion and generic resend requests.
- TOTP MFA encrypts authenticator secrets at rest using `SATARK_MFA_ENCRYPTION_KEY`, requires an authenticator code at sign-in, and issues one-time recovery codes stored with Argon2id hashes. The account security panel supports enrollment and disable; disabling MFA revokes all active sessions. Set `SATARK_REQUIRE_MFA=true` to block workspace access until each account enrolls an authenticator; the setup routes remain available so users can enroll. Generate the key with `python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'` and keep it stable in a secret manager. If the key is lost, enrolled factors cannot be decrypted.
- SMTP delivery uses `SATARK_SMTP_*`; `SATARK_PUBLIC_BASE_URL` must be the trusted public origin. Password-reset and verification requests return generic responses whether an account exists or email is unavailable.
- Every tenant-scoped API verifies a membership row and allowed role before accessing a case or workspace. PostgreSQL also enables and forces row-level security on tenants, cases, notes, case tasks, evidence, findings, reports, audit events, approvals, ingestion checkpoints, and investigation jobs. The API binds the authenticated user to a transaction-local setting. The investigation worker authenticates to PostgreSQL as `satark_worker`; only that database identity can claim across-tenant queue rows, and it must set the requesting actor identity before reading case content. The legacy `satark_ingest` role is still created and checked at readiness; the Wazuh worker that used it has been removed. Neither worker uses a user-settable worker GUC as an authorization bypass. The membership table has forced RLS: ordinary users see only their own membership rows, and workspace owners receive a tenant-scoped membership-management context only after backend authorization.
- Workspace creation grants the creating account the owner role. Owners can invite existing or unregistered email addresses as responder, analyst, or viewer. Invitation tokens are stored as digests, expire after seven days, are single-use, and are bound to the invited email; SMTP and `SATARK_PUBLIC_BASE_URL` must be configured. Invitations use a token-scoped PostgreSQL RLS policy so an invited user can accept before becoming a member.
- There is no browser-visible service key or database credential.

## Case investigation tasks

FIRSTLIGHT exposes tenant-scoped `GET /api/tasks?tenant_id=…&case_id=…`, `POST /api/tasks`, and `PATCH /api/tasks`. Tasks are bound to one case and tenant, with title, bounded description, priority, optional workspace-member assignee, optional timezone-aware due date, status, creator/updater and timestamps. Supported states are `open`, `in_progress`, `blocked`, `done` and `cancelled`; supported priorities are `low`, `normal`, `high` and `urgent`. Owners/responders can assign tasks; analysts can create tasks and update their progress; viewers are read-only. Every create/update appends a tenant audit event. There is no destructive delete endpoint; cancel a task to preserve history. Migration `20261109_0011_case_tasks` adds forced PostgreSQL RLS for the task table.

## Evidence integrity

Uploaded files are bounded to 4 MiB per object and checked against supported content signatures. Each object is stored under a server-generated identifier inside a tenant/case directory. The database stores the SHA-256 digest and metadata. Download and verification endpoints recompute the digest. A matching digest proves the stored bytes match the recorded upload digest; it does not prove original-source authenticity or independently establish chain of custody.

Investigation processing is limited to 500 evidence records, 32 MiB total evidence bytes, 4 MiB per object, and a 1 MiB result snapshot. Deterministic findings reference evidence IDs; tampered bytes are not treated as trusted evidence.

## Backup, verification, and restore

The repository includes `scripts/satark_backup.py` for a versioned archive containing a consistent database export, the private evidence tree, and a SHA-256 manifest. The utility verifies every referenced filesystem and S3 object against its SHA-256 digest, rejects symlinks and unsafe cross-platform archive paths, exports S3 objects into the evidence archive, sets private POSIX modes, and rebases stored object keys to the restored filesystem volume. Those mode bits do not configure restrictive NTFS ACLs on Windows; Windows operators must enforce and verify access with filesystem ACLs before using backups containing sensitive data. PostgreSQL dump/restore and evidence rebasing are covered by CI. For PostgreSQL, set `SATARK_BACKUP_DATABASE_URL` to a separate superuser or BYPASSRLS-capable backup/restore connection with the necessary target-database creation privileges; restore into a pre-created empty target database. Never reuse that credential for the runtime API.

Stop SATARK API and worker writers before creating a backup so the database and evidence files represent the same point in time:

~~~bash
docker compose -f docker-compose.local.yml stop web firstlight-investigation-worker streamlit firstlight-api
docker compose -f docker-compose.local.yml run --rm --no-deps firstlight-api \
  python /app/scripts/satark_backup.py create --output /data/backups/satark-$(date -u +%Y%m%dT%H%M%SZ).tar.gz
docker compose -f docker-compose.local.yml run --rm --no-deps firstlight-api \
  python /app/scripts/satark_backup.py verify /data/backups/<backup-file>.tar.gz
~~~

Restore only into an empty target database and empty evidence directory:

~~~bash
docker compose -f docker-compose.local.yml run --rm --no-deps \
  -e SATARK_DATABASE_URL=sqlite:////data/restore/satark.db \
  -e SATARK_EVIDENCE_DIR=/data/restore/evidence firstlight-api \
  python /app/scripts/satark_backup.py restore /data/backups/<backup-file>.tar.gz
~~~

For PostgreSQL, install the matching `pg_dump` and `pg_restore` client tools and set `SATARK_DATABASE_URL` to the empty target database. The restore command does not drop existing database objects. Test restores in an isolated environment before production use.

The archive created directly by `scripts/satark_backup.py` is not encrypted. The production `scripts/run_satark_backup.sh` wrapper uploads it to Restic, which encrypts the off-host snapshot, and removes the temporary plaintext archive on normal/error exit. Direct/manual archive use must be encrypted with an approved KMS, age, or GPG workflow before off-host transfer; restrict file permissions and retention. Do not place backup archives inside the live evidence directory. Backup/restore code is not a substitute for scheduled restore drills, PostgreSQL WAL/PITR, or tested recovery objectives.

## Current limitations

- MFA and email verification are implemented as configurable account policies. Email verification is enforced with `SATARK_REQUIRE_EMAIL_VERIFICATION=true`; organization-wide mandatory MFA is enforced with `SATARK_REQUIRE_MFA=true` and a stable `SATARK_MFA_ENCRYPTION_KEY`. Login throttling is database-backed per normalized email. An optional Nginx edge profile in `deploy/nginx/satark.conf` adds per-IP limits for authentication, workspace invitations, and general API traffic; enable it with `docker compose -f docker-compose.local.yml --profile edge up --build`. Configure exact trusted proxy CIDRs before using it behind a load balancer, and terminate TLS at the trusted edge.
- Workspace owners can add existing SATARK accounts, manage member roles/removal, and send/revoke time-limited invitations for unregistered users.
- PostgreSQL RLS is now enabled and forced on the core tenant data tables, with an integration test that uses a non-owner, non-superuser application role. SQLite relies on API membership checks. The membership mapping table also has forced RLS. The membership policy exposes only the current user's rows or a tenant-scoped owner-management context set after backend role checks. Investigation queue access is granted only to the dedicated PostgreSQL worker identity; the membership helper is narrowly scoped, owned by a NOLOGIN non-bypass role, and uses a pinned search path. A production threat-model review, role/privilege review, and adversarial concurrency testing are still required.
- The hash-linked audit stream is application-managed and PostgreSQL rejects ordinary UPDATE/DELETE mutations through a trigger. It is not externally anchored and is not a certified chain-of-custody service.
- FIRSTLIGHT's first-party Linux sensor requires its own target-environment acceptance; its enrollment and event ingestion do not certify physical endpoint coverage or live response.
- No live endpoint, account, network, or process response action is executed by the FIRSTLIGHT investigation worker.
- The migration branch must pass Python, frontend, browser/accessibility, migration, and security checks before it is merged or deployed.

## Validation

From the repository root:

~~~bash
python -m pip install -r firstlight-api-requirements.txt pytest
SATARK_DATABASE_URL=sqlite:////tmp/satark-test.db alembic upgrade head
SATARK_DATABASE_URL=sqlite:////tmp/satark-test.db python -m pytest -q tests/test_satark_backend.py tests/test_firstlight_investigation_worker.py
~~~

From `web/`:

~~~bash
npm ci
npm run test:ci
npm run test:browser
~~~



`/api/health/storage` also fails closed when mandatory MFA or email verification is misconfigured. When an enrolled MFA factor exists, readiness verifies that the configured Fernet key can decrypt it; rotating or losing the key without a planned re-enrollment procedure prevents sign-in and causes readiness failure.
