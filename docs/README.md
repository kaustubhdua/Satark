# SATARK Documentation Index

SATARK is organized into two distinct product offerings under one security platform:

1. **SATARK File Guard** — Offline-first Android and browser-local file, URL, QR, PDF, image, and media inspection. No server upload is required for local checks.
2. **FIRSTLIGHT** — Self-hosted multi-tenant security investigation workspace backed by FastAPI, PostgreSQL with Row-Level Security (`satark_runtime`, `satark_worker`, `satark_backup`, `satark_rls_definer`), durable workers, S3/filesystem evidence storage, first-party native Linux sensor ingestion, and guarded response approvals.

## Product & Architecture
- [Architecture](ARCHITECTURE.md) — System boundaries, trust zones, and data flows.
- [Supported Formats](SUPPORTED_FORMATS.md) — Accepted file/media formats, size caps, and limits.
- [Analysis Limitations](ANALYSIS_LIMITATIONS.md) — Explicit boundaries of static, heuristic, and ML checks.
- [UI Design](UI_DESIGN.md) — Design tokens and responsive interface guidelines.

## SATARK File Guard (Android & Local Inspection)
- [Offline File Guard](OFFLINE_FILE_GUARD.md) — Offline inspection workflow and guarantees.
- [Android File Guard Architecture](ANDROID_FILE_GUARD_ARCHITECTURE.md) — Kotlin/SAF/WorkManager/Chaquopy architecture.
- [Android Device QA](ANDROID_DEVICE_QA.md) — Physical-device vs emulator acceptance boundary.
- [Privacy — File Guard](PRIVACY_FILE_GUARD.md) — Local processing and zero-upload boundaries.
- [Local IOC Cache](LOCAL_IOC_CACHE.md) — Offline indicator cache format and sync boundaries.
- [Local YARA Rules](LOCAL_YARA_RULES.md) — Deterministic byte/structure rule matching.

## FIRSTLIGHT (Self-Hosted Investigation Workspace)
- [FIRSTLIGHT Overview](FIRSTLIGHT.md) — Case, evidence, findings, timeline, and report lifecycle.
- [Self-Hosted Backend](SELF_HOSTED_BACKEND.md) — FastAPI, PostgreSQL roles, and worker setup.
- [Hosted & Production Deployment](PRODUCTION_DEPLOYMENT.md) — Docker Compose, TLS, and environment configuration.
- [Local-Only Deployment](LOCAL_ONLY_DEPLOYMENT.md) — Running the web workspace in browser-only mode.
- [Native endpoint sensor](NATIVE_ENDPOINT_SENSOR.md) — First-party Linux telemetry, enrollment, privilege-separated response.
- [Backup & Restore](PRODUCTION_BACKUPS.md) — Encrypted/verified PostgreSQL + evidence backup and recovery.

## Models, Security, & Release
- [Model Cards](MODEL_CARDS.md) — Dataset provenance, licences, evaluation metrics, and limitations.
- [Security Review (ASVS)](SECURITY_REVIEW_ASVS.md) — Application security controls and boundaries.
- [Authorization Matrix](AUTHORIZATION_MATRIX.md) — Role and tenant isolation rules.
- [Release Readiness](RELEASE_READINESS.md) — Verification gates and sign-off criteria.
