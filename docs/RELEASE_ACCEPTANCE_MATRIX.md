# Release acceptance matrix

This matrix is intentionally conservative. A source file, mock test or green unrelated workflow does not satisfy an external acceptance gate. Update the exact SHA and evidence links after every release-candidate change.

**Candidate branch:** `codex/satark-mainline-integration`  
**Baseline main SHA:** `c667c73bd280d9f4b8605824cc7957ef81c04164`  
**Latest recorded integration SHA at document creation:** `53be281b7182cf4308237d16879b8925e983365c` (subsequent commits require this field to be refreshed).

## SATARK File Guard

| Gate | Status | Evidence / outstanding work |
|---|---|---|
| Offline architecture and privacy boundary | NOT TESTED | Inspect final merged manifest and built APK; prove no scanner upload/analytics dependency |
| Fresh debug build | NOT TESTED | Android File Guard workflow on final integration SHA |
| Release APK build and signing | NOT TESTED | Produce release APK, signer identity and SHA-256 |
| SAF file picker and folder grants | NOT TESTED | Emulator and physical-device tests |
| Sharesheet and multiple shared files | NOT TESTED | Physical-device test matrix |
| Large/malformed file and cancellation | NOT TESTED | Bounded parser, cancellation, process-death and cleanup tests |
| Local history/report integrity | NOT TESTED | Database migration, corruption and digest-verification tests |
| Offline operation | NOT TESTED | Built APK network inspection and airplane-mode test |
| Dataset provenance and license | NOT TESTED | Source/version/license/checksum/redistribution record required |
| Detection evaluation | NOT TESTED | Independently labelled holdout, duplicate leakage check, precision/recall/FPR/FNR |
| TalkBack, font scaling and accessibility | NOT TESTED | Physical device and accessibility audit |

**File Guard release decision: NOT ACCEPTED.** A green Android compile alone is insufficient.

## FIRSTLIGHT

| Gate | Status | Evidence / outstanding work |
|---|---|---|
| Native architecture and Wazuh-free runtime | IN PROGRESS | Native API, agent, protocol and response executor ported; run final repository-wide runtime/dependency/config/UI scan |
| PostgreSQL clean upgrade | NOT TESTED on integration SHA | Run migrations 0012–0014 against clean PostgreSQL |
| Upgrade from supported prior schema | NOT TESTED on integration SHA | Exercise supported 0011 upgrade path and any documented production predecessor |
| PostgreSQL RLS / runtime role | NOT TESTED on integration SHA | Actual non-superuser role, multiple tenants and negative access tests |
| Sensor enrollment and one-time secret no-store | IMPLEMENTED, NOT TESTED on integration SHA | API tests and hosted HTTP header acceptance |
| Sensor key rotation and recovery | IMPLEMENTED, NOT TESTED on integration SHA | MultiFernet keyring plus dry-run/apply rotation utility; verify backup/recovery procedure |
| Event identity and database idempotency | IMPLEMENTED, NOT TESTED on integration SHA | Unique `(sensor_id,event_id)` registry and concurrent PostgreSQL tests |
| Bounded journal and offline recovery | IMPLEMENTED, NOT TESTED on integration SHA | Run spool, rotation, truncation, interrupted-write and reboot tests |
| Native detection and correlation evaluation | PARTIAL | Rule/evidence pipeline exists; independently labelled holdout and metrics required |
| Evidence object persistence | PARTIAL | Filesystem/S3 code exists; real S3 failure/reconciliation and integrity acceptance required |
| Worker durability | PARTIAL | Job lease/retry code and tests exist; real restart, cancellation and dead-letter acceptance required |
| Hosted authentication/MFA | IMPLEMENTED, NOT TESTED | Real hosted login, MFA, recovery, session rotation and revocation required |
| Native response privilege separation | IMPLEMENTED, NOT TESTED | Unprivileged agent + separate CAP_NET_ADMIN daemon + UNIX IPC; actual systemd/nftables acceptance script supplied |
| Response receipts and independent verification | PARTIAL | Local durable helper receipt and human verification path; lost-ack/restart/manual recovery acceptance required |
| Multi-replica response ledger | BLOCKED | SQLite ledger is single-host; shared durable queue required before multi-replica API deployment |
| Backup and isolated restore | PARTIAL | CI PostgreSQL drill exists; off-host repository and production isolated restore not verified |
| Production deployment exact SHA | NOT TESTED | No deployment of this integration SHA authorized or verified |

**FIRSTLIGHT release decision: NOT ACCEPTED.** Real Linux endpoint, PostgreSQL, object store, worker, hosted auth/MFA, backup/restore and production exact-SHA acceptance remain required.

## Exact-SHA evidence policy

- Record workflow run IDs and exact `head_sha` for CI, FIRSTLIGHT API CI, Web CI, Android File Guard, CodeQL, security scans and production smoke.
- Do not transfer a green result from a parent or earlier SHA to a later commit.
- Mark skipped, unavailable or mocked tests as NOT TESTED or BLOCKED.
- Record external operator, host/OS, commands, timestamps, artifacts and cleanup for Linux, Android, object-store and backup acceptance.
- Release gate must reject a missing or non-success required workflow for the exact release SHA.
