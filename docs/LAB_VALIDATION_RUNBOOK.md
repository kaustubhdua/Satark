# SATARK / FIRSTLIGHT isolated lab validation

**Current architecture:** self-hosted FastAPI + PostgreSQL + private evidence storage, Next.js UI, persistent investigation workers and first-party Linux sensors. The Android File Guard remains offline. This runbook supersedes older Supabase-specific lab instructions in this file's history; do not provision or modify an unrelated Supabase project for SATARK.

This runbook does not claim that a live lab or provider integration has passed. Run only in dedicated non-production environments.

## Stop conditions

Stop without writes if the database/provider target is not the approved isolated environment, if the candidate SHA is unknown, if a migration plan contains unexpected changes, if credentials/CA are missing, if the selected agent is not disposable, or if a required step is skipped. Never place credentials, bearer tokens, raw malware or customer evidence in logs or GitHub artifacts.

## Evidence bundle

Record repository, exact candidate SHA, UTC timestamps, environment, workflow URL, runtime versions, command and exit code, redacted provider identifiers, assertion counts, and sanitized evidence artifact references. Use PASS / FAIL / BLOCKED / SKIPPED / UNVERIFIED exactly as defined in [EXTERNAL_ACCEPTANCE_RUNBOOK.md](EXTERNAL_ACCEPTANCE_RUNBOOK.md).

## P1 — real tenant and object-storage isolation

1. Deploy a dedicated non-production SATARK stack using [PRODUCTION_DEPLOYMENT.md](PRODUCTION_DEPLOYMENT.md).
2. Create two distinct tenants, tenant A and tenant B. Create separate owner, analyst and viewer users. Do not reuse database superusers as application identities.
3. Configure the actual private evidence-storage provider, TLS, encryption, retention and audit logging.
4. Run `tests/test_authorization_matrix.py`, `tests/test_satark_isolation_and_uploads.py`, and the PostgreSQL integration suite on the isolated environment.
5. Through the real application API, prove tenant A cannot list/read/write/export tenant B cases, evidence, findings, notes or reports, and vice versa. Prove viewer writes are rejected.
6. Upload evidence, verify SHA-256, restart the API/worker, and read back using the same authorized identity. Test object-store timeout, missing object, corrupted bytes and metadata mismatch.
7. Capture only redacted identity/role IDs, assertion counts, object IDs and digest summaries.

Mocks and local PostgreSQL tests do not replace this live test. A missing provider or test account is BLOCKED, not PASS.

## P2 — Native Linux sensor round trip

1. Enroll a disposable Linux endpoint in a test tenant/case and install the first-party sensor using docs/NATIVE_ENDPOINT_SENSOR.md.
2. Verify incremental auth-log collection, process snapshots, active outbound TCP/UDP metadata and file-integrity events.
3. Verify the hash-chained local journal, signed HTTPS upload, persistent nonce replay rejection, deduplication and checkpoint behavior across restarts.
4. Rotate and revoke the sensor key. Confirm the old key fails and revoked sensors cannot upload or poll for commands.
5. Use two tenants to prove sensor/case binding and RLS isolation.
6. Only after telemetry passes, enable the response preview in an isolated lab and test the fixed nftables block, protected-network rejection, five-minute expiry, lost-ack behavior and independent verification.


## P3 — guarded endpoint response

Follow [FIRSTLIGHT_RESPONSE_EXECUTOR.md](FIRSTLIGHT_RESPONSE_EXECUTOR.md) and [FIRSTLIGHT_LIVE_RESPONSE.md](FIRSTLIGHT_LIVE_RESPONSE.md).

- Use a disposable Linux VM with systemd and iptables; the bootstrap telemetry agent container alone is not a response-ready endpoint.
- Install manager command definition only after reviewing its configuration diff and setting the script's explicit lab confirmation.
- Install the endpoint TTL watchdog on the disposable agent.
- Use a dedicated, controlled test-client source IP and prove it is safe to block for the short TTL. Do not block a public resolver, shared NAT, admin or production IP.
- Use four distinct identities for requester, approver, executor and verifier.
- Verify actual firewall state, client connectivity, automatic TTL reversal, manual reversal, helper socket restart recovery and journal logs.
- Record provider references and the durable ledger. API submission is not endpoint verification.
- Keep live response disabled unless an independent lab reviewer signs the TTL/reversal evidence.

## P4 — detection evaluation

Use [MALWARE_CORPUS_ACQUISITION.md](MALWARE_CORPUS_ACQUISITION.md) to obtain legally usable binaries in an isolated environment. Validate manifest hashes with `scripts/validate_detection_corpus.py`, then evaluate with `scripts/evaluate_file_guard.py`. Record dataset terms, provenance, split method, overlap review, per-format metrics, unscanned files, confidence intervals, false positives and missed families. Never use synthetic fixtures as production accuracy evidence.

## P5 — evidence integrity and restore

1. Upload test evidence and independently compute SHA-256.
2. Mutate one byte, truncate, reorder and substitute evidence IDs; each change must be detected.
3. Verify tenant/case authorization for every read and export.
4. Create an encrypted off-host Restic backup using [PRODUCTION_BACKUPS.md](PRODUCTION_BACKUPS.md).
5. Restore to a fresh isolated host/database/evidence volume.
6. Verify PostgreSQL rows/migrations, evidence hashes, response-ledger integrity, tenant isolation and authenticated application readback.
7. Record measured RPO/RTO. A local archive or CI-only restore is not an off-host disaster recovery pass.

## P6 — security and usability

Follow [SECURITY_REVIEW_ASVS.md](SECURITY_REVIEW_ASVS.md) and [USABILITY_ACCEPTANCE_STUDY.md](USABILITY_ACCEPTANCE_STUDY.md). CodeQL, dependency audits and ZAP passive baseline are supporting automated evidence only. Independent security review and first-time-user sessions must be performed by people who did not implement the system.

## P7 — release and rollback

- All required GitHub Actions checks must pass on the exact immutable candidate SHA.
- Confirm image digests, migration version, configured storage, TLS, health/readiness, logs, metrics and alert delivery.
- Verify encrypted off-host backups and complete isolated restore.
- Verify deployed SHA from hosting metadata.
- Rehearse rollback and recovery before switching public traffic.
- Keep production **NO-GO** if any applicable requirement is BLOCKED, SKIPPED or UNVERIFIED.

## Status vocabulary

- PASS — actually executed, all assertions passed, evidence attached for exact SHA.
- FAIL — executed and one or more assertions failed.
- BLOCKED — authorization, credentials, environment, device or reviewer unavailable.
- SKIPPED — did not execute; counts as BLOCKED for release.
- UNVERIFIED — no adequate evidence is recorded.
