# External acceptance execution runbook

**Candidate:** SATARK / FIRSTLIGHT. Use one immutable candidate SHA throughout each run.  
**Status at creation:** all six external acceptance areas below are **BLOCKED / UNVERIFIED** until real evidence is attached. This document is an execution protocol, not proof that a lab, deployment or review exists.

## Global evidence contract

Every run records: candidate SHA, UTC start/end, environment, operator/reviewer, tool versions, exact commands, exit codes, test counts, redacted logs/artifact references, and a final PASS / FAIL / BLOCKED / SKIPPED / UNVERIFIED status.

- PASS means the test actually ran, all assertions passed, and evidence is attached for that SHA.
- SKIPPED is BLOCKED for release.
- Never store API tokens, passwords, raw incident telemetry, malware binaries, private user files or customer data in GitHub issues/artifacts.
- Use disposable, isolated systems. Do not use production agents, public customer endpoints or a production tenant for destructive/response tests.
- Do not set feature flags or deployment secrets to make a check appear green.

## 1. Physical Android devices and real sharing apps

Follow [ANDROID_DEVICE_QA.md](ANDROID_DEVICE_QA.md). Install the exact APK from CI on at least two physical ARM64 devices, including an Android 13+ device and an OEM with aggressive background limits.

Start with:

```bash
python scripts/android_physical_device_acceptance.py --output artifacts/android-device-baseline.json
```

Then manually run WhatsApp single/multi, Telegram single/multi, Files/Downloads/browser share, URI revocation, SAF, WorkManager, airplane-mode, privacy and performance scenarios. The baseline script is read-only and cannot mark the manual tests passed. Attach redacted observations and APK hash to the private release evidence bundle.

**Blocked by:** physical device access, app versions/accounts, authorized operator time and independent review.

## 2. FIRSTLIGHT native Linux sensor and response acceptance

Use docs/NATIVE_ENDPOINT_SENSOR.md and docs/FIRSTLIGHT_IMPLEMENTATION_STATUS.md. Keep SATARK_ENABLE_LIVE_RESPONSE=false until every endpoint test below passes on a disposable Linux VM.

1. Enroll a disposable Linux endpoint into a dedicated test tenant/case. Record the exact sensor ID and one-time key fingerprint; do not put the raw key in the report.
2. Install the native sensor with the repository installer. Configure the distribution-specific auth-log path and verify collection service permissions.
3. Generate controlled failed/successful authentication events, a harmless process start/exit, a known TCP/UDP connection, and add/modify/remove a test file under an explicitly selected path.
4. Verify local journal hash-chain integrity, incremental log cursor behavior, process/network/FIM events, HMAC signatures, event deduplication, upload retry, restart recovery and checkpoint advancement.
5. Prove key rotation invalidates the old key, revocation rejects new uploads, nonce replay is rejected, and a sensor cannot access another tenant's case.
6. In an isolated lab only, configure protected management CIDRs and enable the native response feature. Approve a public test IP block with four distinct requester/approver/executor/verifier identities. Verify the endpoint's nftables table, automatic five-minute expiry, protected-network rejection and manual recovery.
7. Simulate a lost command acknowledgement and confirm the command is not automatically replayed. Record the resulting unknown state and the operator reconciliation.
8. Record exact commit SHA, host OS/kernel, command outputs, event/evidence IDs, timestamps, before/after firewall state, response ledger audit verification and independent reviewer sign-off.

A command submission or sensor acknowledgement is not proof of containment. Do not test response on production endpoints. The current response supports only a five-minute nftables IP block; it does not support account disabling, process killing or host isolation.

**Blocked by:** owner-controlled disposable Linux host, HTTPS staging API, two isolated tenants, protected-network inventory, four separate identities and an independent endpoint verifier.

## 3. Real tenant identities and evidence storage

SATARK's documented production architecture is self-hosted Docker + PostgreSQL + private evidence storage; it is not the unrelated Render services or archived Neon branch discovered in the connected account. Do not attach SATARK to another project's database or storage.

1. Provision a dedicated non-production SATARK environment using [PRODUCTION_DEPLOYMENT.md](PRODUCTION_DEPLOYMENT.md), with separate PostgreSQL runtime and backup roles.
2. Create tenant A and tenant B with separate owner/analyst/viewer identities. Do not reuse a superuser or service-role identity as an end-user test account.
3. Configure the actual private object-storage provider used by the environment. Store credentials only in its secret manager. Verify TLS, private bucket policy, encryption, lifecycle, versioning/retention and audit logs.
4. Upload uniquely generated test evidence into tenant A and tenant B. Read, verify, export, mutate, delete, and cross-reference records as each role.
5. Prove tenant A cannot enumerate/read/write/export tenant B cases, evidence, findings, notes or reports; repeat in the other direction. Prove viewer writes fail. Test object-key guessing and presigned URL leakage.
6. Restart the API/worker and re-read each object by its authorized identity. Inject object-store timeout, missing object, corrupted bytes and database/object metadata mismatch; all must fail closed.
7. Record object IDs, hashes, storage policy evidence, identity/role matrix, HTTP status/assertion summaries and redacted audit references.

CI Postgres tests are valuable regression tests but do not replace distinct real identities and the configured object-storage provider. No SATARK Render service or Render Postgres database was present in the connected Render workspace at the time this runbook was written; no unrelated service was modified.

**Blocked by:** owner-selected host/provider, cost/retention decision, provider credentials, DNS/TLS and distinct test identities.

## 4. Independently labelled malware corpus

Use [MALWARE_CORPUS_ACQUISITION.md](MALWARE_CORPUS_ACQUISITION.md). The existing evaluator is offline; the new `scripts/validate_detection_corpus.py` validates manifest provenance and hashes before evaluation.

1. Select a corpus whose terms permit the intended research use. Record license/terms, source, collection date and labelling methodology.
2. Keep malware samples outside the Git repository and ordinary developer workstation. Use a dedicated isolated analysis host/VM, no shared folders, no auto-preview, no execution and controlled egress.
3. Include both benign and malicious binaries; keep a time-separated or family-held-out evaluation split; review overlap with training hashes/rules.
4. Have labels independently reviewed. Track source/family and deduplicate exact and near-duplicate samples.
5. Build a versioned manifest with per-sample SHA-256, label, file type, provenance and split metadata. Run the manifest validator, then `scripts/evaluate_file_guard.py`.
6. Publish per-format precision/recall/specificity/FPR/FNR, abstention/coverage, unscanned counts and confidence intervals. Include reviewed false positives and misses. Do not turn an alert/no-alert into a safe/malicious certainty claim.

**Blocked by:** approved dataset terms, safe isolated corpus storage, sufficient benign/malicious binaries, independent labelling and reviewer sign-off.

## 5. Production deployment, off-host encryption and full restore

Use [PRODUCTION_DEPLOYMENT.md](PRODUCTION_DEPLOYMENT.md) and [PRODUCTION_BACKUPS.md](PRODUCTION_BACKUPS.md).

1. Select a host, domain, region, data residency, retention policy, budget and responsible operator. Confirm costs before provisioning.
2. Deploy the exact candidate SHA on an owner-controlled Linux host. Configure TLS, SMTP, PostgreSQL, private evidence storage, persistent response ledger, workers and redacted observability.
3. Use separate runtime and backup database roles. Restrict network access; never expose PostgreSQL or the response helper socket publicly.
4. Provision an independent S3-compatible backup destination. Generate a Restic password and store it separately in an approved password manager/offline recovery vault. Never commit credentials.
5. Initialize Restic, start the backup scheduler, and verify a real encrypted snapshot in the remote repository.
6. On a separate recovery host, restore to an empty isolated database and evidence directory. Verify PostgreSQL rows/migrations, all evidence hashes, response ledger integrity/audit chain, tenant boundaries and authenticated application readback.
7. Measure RPO/RTO; test missing remote, wrong password, corrupted snapshot, interrupted upload and rollback. Capture the exact deployed SHA and image digests.
8. Do not point the live domain to the new stack until the owner approves the deployment and the recovery drill passes.

**Blocked by:** host/domain, SMTP, private storage, off-host backup account, secrets, cost approval and operator access. No SATARK service or Render Postgres instance was available in the connected Render workspace; no deployment was attempted.

## 6. Independent security and first-time usability reviews

Use [SECURITY_REVIEW_ASVS.md](SECURITY_REVIEW_ASVS.md) and [USABILITY_ACCEPTANCE_STUDY.md](USABILITY_ACCEPTANCE_STUDY.md).

- A reviewer who did not implement the feature must assess web/API/mobile trust boundaries, authorization, tenant isolation, evidence integrity, upload parsing, secrets, dependencies, response approval and recovery.
- Run source review, CodeQL, dependency/SBOM checks, ZAP passive baseline, OWASP ASVS/WSTG and MASVS/MASTG mapping. Active tests require explicit authorization and an isolated target.
- Retest every finding and attach the original finding, severity, affected version, fix commit, regression test and reviewer disposition.
- Recruit at least five participants unfamiliar with SATARK for moderated task-based usability testing. Use synthetic files and test tenants. Measure task completion, time, errors, help requests and post-task confidence. Include desktop, mobile, keyboard-only and screen-reader participants where possible.
- The independent reviewer, not the implementer, signs the acceptance report. Do not write “independent review passed” based on an AI/self-review or automated scanner.

**Blocked by:** external security reviewer and participant recruitment/consent. Internal automated checks can reduce risk but cannot impersonate these reviews.

## Release gate

All six areas remain release-blocking until the required evidence is attached for the exact candidate SHA. Production readiness remains **NO-GO** while any applicable gate is BLOCKED, SKIPPED or UNVERIFIED.
