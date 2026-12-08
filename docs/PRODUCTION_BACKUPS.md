# SATARK encrypted off-site backups

The production backup service uses the open-source [Restic](https://restic.net/) repository format. It creates a consistent SATARK archive (PostgreSQL dump, private evidence objects and FIRSTLIGHT response ledger), verifies its internal SHA-256 manifest, uploads it to a separate Restic repository, runs a repository integrity check, applies retention, and confirms that a SATARK snapshot is visible.

## Configure an independent destination

Use a bucket/account that is not on the SATARK application host. For an S3-compatible Restic destination, put static AWS credentials in the optional gitignored `./secrets/aws-backup.env` file (or use the host's workload identity). Do not put credentials in the committed template or pass empty credential variables, which can shadow workload identity.

```dotenv
# ./secrets/aws-backup.env — chmod 600; never commit
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
AWS_DEFAULT_REGION=us-east-1
```

The S3 evidence store is configured separately with `SATARK_EVIDENCE_BACKEND=s3`, `SATARK_S3_BUCKET`, `SATARK_S3_PREFIX`, and `SATARK_S3_REGION` in the private root `.env`. Use separate optional files: `aws-api.env` (API read/write), `aws-evidence-read.env` (investigation GetObject only), `aws-evidence-write.env` (if a separate evidence writer is configured), and `aws-backup.env` (evidence read plus Restic repository access).

Create `secrets/backup/restic-password` with a long, unique Restic repository password and protect it:

```sh
mkdir -p secrets/backup
umask 077
openssl rand -base64 48 > secrets/backup/restic-password
sudo chown root:10001 secrets/backup secrets/backup/restic-password
sudo chmod 0750 secrets/backup
sudo chmod 0440 secrets/backup/restic-password
```

The backup container runs as UID/GID 10001 and mounts only `secrets/backup`; no API or sensor credentials are exposed to it. The directory is group-traversable (0750) and the password file is group-readable (0440), neither world-readable. The backup container mounts only `secrets/backup` and cannot read application or sensor credentials.

The password is not recoverable from the repository. Store a separate copy in an approved password manager or offline recovery vault. Do not commit it. Preserve FIRSTLIGHT_SENSOR_ENCRYPTION_KEY separately in a secret manager; database backups contain encrypted sensor credentials but never the decryption key.

Initialize the remote repository once, after reviewing the exact repository URL and credentials:

```sh
docker compose -f docker-compose.production.yml --profile backup run --rm --entrypoint restic satark-backup init
```

Start the scheduler:

```sh
docker compose -f docker-compose.production.yml --profile backup up -d satark-backup
docker compose -f docker-compose.production.yml logs -f satark-backup
```

The scheduler runs immediately and then every `SATARK_BACKUP_INTERVAL_SECONDS` (default 86400). It keeps 7 daily, 4 weekly and 12 monthly snapshots by default. The integrity check reads a configurable subset (default 5%) of repository data each run.

The local SATARK archive is plaintext but created with mode 0600 inside a mode-0700 backup directory. It is removed only after Restic returns the new snapshot ID, the retention operation completes, the repository integrity check succeeds, and that exact snapshot is visible. If any upload or verification step fails, the private local archive is retained for operator retry/investigation; do not copy it to an unencrypted destination. Remove it manually only after a verified off-site snapshot exists. This also avoids deleting another concurrent backup's temporary archive.

## Restore drill

Do not restore over the live database or evidence volume. On an isolated recovery host, configure the same Restic repository and password file, then:

1. List and choose a known-good snapshot: `restic snapshots --tag satark`.
2. Restore the snapshot to a temporary directory: `restic restore <snapshot-id> --target /recovery/restore`.
3. Run `python scripts/satark_backup.py verify /recovery/restore/backups/satark-....tar.gz`.
4. Restore into an empty isolated PostgreSQL database and evidence directory using `python scripts/satark_backup.py restore <archive> --database-url <isolated-target-url> --evidence-dir /recovery/evidence --response-ledger /recovery/firstlight-response.sqlite3`.
5. Start the API on the isolated host with the dedicated migration/admin URL plus independent investigation-worker and Wazuh-ingestion passwords configured. Its startup hardener must transfer the restored tenant-access SECURITY DEFINER function to the NOLOGIN, non-bypass owner, recreate/restrict runtime, investigation-worker and ingestion roles, reapply exact grants and complete migrations before the API starts.
6. Wait for `/api/health/storage` to return HTTP 200, then verify evidence hashes, FIRSTLIGHT response ledger integrity, login/MFA recovery and cross-tenant isolation before considering failover. Do not expose the restored application while readiness is failing.

The repository destination, access keys, password vault and recovery host must be independent of the production host. CI's local PostgreSQL round-trip test is not a substitute for a real off-host recovery exercise. The backup service fails closed if Restic is not configured or the remote repository is unavailable.
