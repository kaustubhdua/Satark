# Self-hosted production deployment

SATARK/FIRSTLIGHT production uses a self-hosted Docker deployment with PostgreSQL, private evidence storage, a persistent response ledger, Next.js, FastAPI, investigation workers and Caddy-managed HTTPS. Android File Guard remains fully offline.

## Hosting prerequisites

- Linux host with Docker Engine and Docker Compose plugin.
- DNS A/AAAA record pointing to the host and inbound TCP 80/443 for Caddy/ACME.
- Persistent disk for PostgreSQL, evidence objects, response ledger, logs and backups.
- SMTP account for verification and password recovery.
- Independent off-host backup destination.
- Do not expose PostgreSQL, internal API ports or endpoint-management interfaces publicly.

A free application tier is not evidence of durable storage or production uptime. Provision a host and confirm its cost, quotas, persistent-volume behavior and backup options before deployment.

## Configure

1. Clone the exact approved SATARK release commit onto the host.
2. Copy deploy/production.env.example to the root .env; replace every placeholder with unique values and run chmod 600 .env.
3. The first PostgreSQL initialization runs deploy/postgres-init/01-create-roles.sh. It creates separate satark_runtime, satark_worker, satark_ingest, satark_backup and NOLOGIN satark_rls_definer roles; only the backup role has BYPASSRLS and restore DDL/TEMP privileges. Configure SATARK_DATABASE_URL for satark_runtime, SATARK_WORKER_DATABASE_URL for satark_worker, SATARK_INGEST_DATABASE_URL for satark_ingest, SATARK_MIGRATION_DATABASE_URL for the satark_admin bootstrap administrator, and SATARK_BACKUP_DATABASE_URL for satark_backup. Set SATARK_WORKER_DB_PASSWORD and SATARK_INGEST_DB_PASSWORD to independent random passwords of at least 32 characters; the API startup hardener creates/rotates both logins and removes the raw passwords from the API process environment. The investigation worker uses the worker URL and can access queue records plus tenant-scoped case/evidence/finding/report/audit data only after setting the requesting actor context. Queue-wide access is bound to PostgreSQL current_user = 'satark_worker', never to the user-settable satark.worker GUC. The satark_ingest role is still created and checked at readiness, but the Wazuh worker that used it has been removed; it is retained only until the legacy role is retired, and no active service should be given its URL. Runtime, worker and ingest roles have no superuser/BYPASSRLS, no role memberships, no DDL or TEMP privileges. The SECURITY DEFINER membership helper is owned by the NOLOGIN, non-bypass definer role and uses a pinned search_path. The API runtime role receives DML only and is checked at readiness. Never use the runtime credential for migrations or backups. URL-encode special characters in all five database URLs. Initialization scripts run only when the PostgreSQL data volume is empty, so rotate credentials through SQL after first initialization rather than expecting environment changes to alter existing roles.
4. Configure FIRSTLIGHT_SENSOR_ENCRYPTION_KEY with a stable Fernet key. Generate it once with: python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'. Store it in a secret manager and use the same value on every API replica. It is not included in database backups; preserve it separately. Losing it makes enrolled sensor credentials unreadable.
5. For S3 evidence storage, configure SATARK_EVIDENCE_BACKEND, bucket/prefix/region and separate per-service credentials. Prefer workload identity. Keep secrets under gitignored ./secrets/ files with restrictive permissions.
6. Keep SATARK_ENABLE_LIVE_RESPONSE=false. Before enabling the limited native Linux response action, configure FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS with every management, API, VPN and critical infrastructure CIDR, then complete the disposable-endpoint acceptance runbook.

Generate independent secrets:

~~~bash
openssl rand -hex 32
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
~~~

## Deploy

```bash
docker compose -f docker-compose.production.yml config --quiet
docker compose -f docker-compose.production.yml build
docker compose -f docker-compose.production.yml up -d
docker compose -f docker-compose.production.yml ps
```

Caddy obtains and renews HTTPS certificates after DNS and ports 80/443 are correctly configured. Verify the public origin, sign-up/email verification, MFA enrollment, session expiry, case access, sensor enrollment, evidence upload/verification, report export and health endpoints before inviting users.

## Native Linux sensor deployment

Native endpoint collection runs on enrolled Linux hosts, not in the web/API container. Use the First-party Linux sensors panel to enroll a sensor against a case, copy the one-time key into the endpoint secret store, and follow docs/NATIVE_ENDPOINT_SENSOR.md. The current collector is polling-based and Linux-only. It is not full EDR and does not support Windows/macOS.

Native response is disabled by default. It currently supports only a fixed five-minute nftables block of a globally routable IP on an enrolled Linux endpoint. It requires protected-network exclusions, distinct requester/approver/executor identities, exact confirmation and independent endpoint verification. Do not enable it on production endpoints before a disposable lab proves block, expiry, protected-network rejection and recovery.

## Backup and isolated restore

Configure the dedicated satark_backup database role, independent Restic repository and protected secrets/backup/restic-password file. Follow PRODUCTION_BACKUPS.md to initialize the remote repository and start the scheduler:

```bash
docker compose -f docker-compose.production.yml --profile backup run --rm --entrypoint restic satark-backup init
docker compose -f docker-compose.production.yml --profile backup up -d satark-backup
docker compose -f docker-compose.production.yml logs -f satark-backup
```

Verify successful snapshots and alert on missing/failed runs. Perform a restore drill on a separate host and empty database/data volume. Verify every evidence hash, the response-ledger audit chain, tenant isolation and application readback. Record RPO/RTO and operator sign-off. Never test restore on the live production database.

## Release discipline

- Pin the exact Git commit and image build inputs; do not deploy a moving branch.
- Run all GitHub Actions checks on the exact SHA before deployment.
- Record image digests, database migration revision and deployed commit SHA.
- Run post-deploy smoke tests for login/MFA, tenant isolation, evidence access, report export, native sensor enrollment/ingestion and audit verification.
- Confirm backups are encrypted and off-host, and perform a scheduled isolated restore drill.
- Keep live response disabled until the native endpoint acceptance report is complete.

A successful docker compose up or a healthy homepage is not proof of production readiness.