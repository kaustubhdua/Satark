# SATARK final completion audit — mainline integration candidate

**Audit scope:** remote repository code, migrations, workflows, deployment files, tests and CI evidence  
**Base:** `main` at `c667c73bd280d9f4b8605824cc7957ef81c04164`  
**Working branch:** the PR #283 mainline integration branch  
**Review PR:** [#283 — mainline native FIRSTLIGHT integration](https://github.com/kaustubhdua/Satark/pull/283) (draft; not merged)  
**Production deployment:** not performed

This audit is an engineering handover, not a production certification. The final candidate SHA and exact workflow results are recorded in the PR head and the final handover report.

## Executive result

The mainline integration preserves the current web and Android product while porting first-party native FIRSTLIGHT work from the divergent native branch. P0/P1 implementation and CI repair work is substantially in place. The hosted and endpoint products are not yet independently accepted in production because several tests require external infrastructure and operator access.

## Verified implementation changes

### Repository and CI
- Created a main-based integration branch; existing branches and PRs were not force-pushed, deleted or merged.
- Reconciled the release gate with current FIRSTLIGHT API, Web and Android workflow names.
- Corrected PostgreSQL role assertions and backup-role TEMP privilege verification.
- Added a first-party runtime guard covering active application code, UI, dependency manifests, Docker/Compose, systemd/deployment and workflow configuration.
- Removed active legacy provider UI references and changed the integrity ledger to advertise native telemetry.
- Kept historical imported-source severity parsing only as an explicit compatibility allowlist; no third-party SIEM runtime is required.

### FIRSTLIGHT native ingestion
- Sensor enrollment uses one-time credentials, encrypted-at-rest keyring support, HMAC-SHA256, timestamp/nonce replay protection, bounded batches and server-side tenant/case binding.
- Enrollment and key-rotation responses set no-store headers.
- Added a key rotation utility with dry-run/apply behavior; SQLite tests verify old-key recovery, successful rotation, repeat safety and fail-closed behavior when the previous key is missing.
- Native event registry enforces database uniqueness on `(sensor_id, event_id)`; duplicate and conflicting payload behavior is tested under concurrent PostgreSQL ingestion.
- File-integrity event identity now includes a persistent observation epoch and generation, preserving retry stability while distinguishing later observations.
- Offline journal/spool is bounded and checkpointed after acknowledgement; tests cover restart, truncation, partial records and retention boundaries.
- Added filesystem and S3 evidence-object reconciliation. S3 tests use a fake client; a real bucket and production fault-injection acceptance remain external.

### Detection and investigation
- FIRSTLIGHT has 14 registered versioned rule entries, including four first-party native sensor rules for authentication bursts/sequences, public destination/common-port observations and script-capable processes from temporary directories.
- Native findings carry stable rule IDs, review dates, provenance, severity/confidence semantics, evidence references, false-positive notes and limitations.
- Browser and Python engines are parity-tested; native browser detections have dedicated tests.
- The rule corpus is deterministic test coverage, not an independently labelled holdout. Precision, recall, false-positive rate, false-negative rate and detection latency are not established.

### Native response
- The collection/uploader agent is unprivileged; only a separate root-owned helper receives `CAP_NET_ADMIN`.
- The helper accepts a fixed action schema, validates public targets and protected networks, owns a dedicated nftables table, uses a local disable switch and persists command receipts.
- Legacy sudoers and direct-helper grants are removed on installer upgrade.
- Systemd syntax and response policy tests run in CI. A separate operator script verifies the live endpoint firewall state.
- The response ledger remains single-host SQLite. Multi-replica response state is not claimed.

### Hosted FIRSTLIGHT
- PostgreSQL migrations, tenant RLS, runtime/worker/backup role hardening and an isolated PostgreSQL backup/restore drill are covered by CI.
- Worker jobs use durable database rows, leases and retry state.
- Evidence storage supports filesystem and S3 backends with integrity checks and reconciliation.
- Production S3, hosted MFA, real worker restart/recovery, off-host backup repository and isolated production restore have not been independently accepted.

### SATARK File Guard
- Android remains a separate offline product; the merged manifest and built APK are checked for Internet and broad storage permissions.
- CI tests the Python bridge, dataset conversion and Android build; the debug APK is signed for evaluation, while release APK/AAB artifacts are unsigned.
- EMBER2024 source revision, Apache-2.0 metadata and APK-split archive checksum provenance are recorded in [File Guard acceptance](FILE_GUARD_ACCEPTANCE.md).
- The app is a historical hash/structural triage tool, not a certified antivirus product. No independent accuracy metrics are claimed.

## CI evidence

See [GitHub Actions](https://github.com/kaustubhdua/Satark/actions) and [PR #283](https://github.com/kaustubhdua/Satark/pull/283). Only checks whose run metadata has the exact final PR head SHA count as final candidate evidence. Earlier green runs are historical evidence and must not be substituted for final-head checks.

The integration CI has exercised:
- Python engine, API, response, worker, native sensor and key rotation tests.
- PostgreSQL migration, RLS/runtime-role assertions, concurrent event idempotency and isolated backup/restore.
- S3 reconciliation fake-client tests.
- Active first-party runtime guard.
- Systemd unit syntax, shell validation, local/production Compose validation and container builds.
- Web typecheck, regression/parity tests, production build and route/browser checks.
- Android Python engine, manifest privacy checks, debug/release build and Android 15 x86_64 emulator install/launch.

## External acceptance still required

| Gate | Status | Required evidence |
|---|---|---|
| Physical Android device | NOT TESTED | Install/upgrade, SAF, Sharesheet, folder grant/revoke, offline traffic, process death, TalkBack and device matrix |
| Production APK signing | BLOCKED | Owner-controlled release signing key and signer verification |
| Live Linux sensor | NOT TESTED | Disposable supported Linux host enrollment, telemetry, rotation, revocation and long-offline recovery |
| Live endpoint response | NOT TESTED | Actual systemd services, nftables application/expiry, lost acknowledgement and independent verification |
| Real S3 evidence store | NOT TESTED | Bucket permissions, TLS, interrupted writes, reconciliation and restore |
| Hosted identity/MFA | NOT TESTED | Real hosted signup, verification, MFA, recovery and session revocation |
| Worker restart/recovery | NOT TESTED | Hosted worker termination, lease expiry, retry and dead-letter recovery |
| Off-host backup restore | NOT TESTED | External repository and isolated restore with measured RPO/RTO |
| Detection evaluation | NOT TESTED | Independently labelled holdout corpus and measured precision/recall/FPR/FNR/latency |
| Production exact-SHA deployment | NOT DEPLOYED | Owner-approved deployment and post-deploy browser/API checks |

## Known limitations and release decision

- Linux telemetry is user-space and intentionally limited; it is not kernel EDR.
- A compromised endpoint root user can modify the collector and local journal.
- The API's shared runtime credential can set transaction-local actor context; RLS is defense in depth against query mistakes, not a boundary against a fully compromised API process.
- Native response is a narrow temporary IP block, not host isolation or arbitrary remediation.
- The response ledger is single-host SQLite.
- File Guard has no certified antivirus claim and no measured detection accuracy.
- Neither product has production acceptance solely from CI.

**Decision: NOT RELEASE-ACCEPTED.** The PR is draft and must remain unmerged until the owner reviews the final exact-SHA evidence and completes the external acceptance gates appropriate to the intended deployment.
