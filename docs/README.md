# SATARK Documentation Index

SATARK has two product surfaces with distinct trust boundaries:

1. **SATARK File Guard** — offline-first Android and browser-local file, URL, QR, PDF, image and media inspection. Local checks do not require uploading the inspected content to a server.
2. **FIRSTLIGHT** — a self-hosted, multi-tenant investigation workspace backed by FastAPI, PostgreSQL/RLS, durable workers, evidence storage and SATARK's native Linux endpoint sensor. FIRSTLIGHT has no Wazuh runtime dependency. It provides bounded Linux telemetry and guarded response; it is not a full EDR/SIEM replacement.

## Architecture and deployment

- [System architecture](ARCHITECTURE.md) — product boundaries, trust zones, data flows and runtime dependencies.
- [Native Linux endpoint sensor](NATIVE_ENDPOINT_SENSOR.md) — collection, enrollment, signed ingestion, journal recovery and guarded response.
- [Production deployment](PRODUCTION_DEPLOYMENT.md) — self-hosted deployment, TLS and environment configuration.
- [Production backups](PRODUCTION_BACKUPS.md) — PostgreSQL and evidence backup, verification and restore expectations.

## File Guard and local analysis

- [Architecture](ARCHITECTURE.md) — offline processing boundaries and File Guard integration.
- [Detection evaluation](DETECTION_EVALUATION.md) — deterministic regression corpus, held-out model metrics and evaluation limitations.
- [Model cards](MODEL_CARDS.md) — dataset provenance, licences, model versions, evaluation metrics and known limitations.
- [Licence review](LICENCE_REVIEW.md) — dataset/source rights decisions, withdrawn artifacts and attribution requirements.

## Engineering, release and owner acceptance

- [Engineering backlog](ENGINEERING_BACKLOG.md) — verified implementation state, remaining engineering work and evidence.
- [Release acceptance matrix](RELEASE_ACCEPTANCE_MATRIX.md) — automated gates, deployment gates and acceptance status.
- [Owner acceptance runbook](OWNER_ACCEPTANCE_RUNBOOK.md) — physical-device, Linux host, object-store, mail, signing-key and recovery checks that require the project owner or deployment operator.
- [Final completion audit](FINAL_COMPLETION_AUDIT.md) — current release assessment and explicit limitations.

**Release boundary:** automated tests do not prove physical-device compatibility, production deployment readiness, backup recoverability or real-world detection effectiveness. Those gates remain separate from code-level completion.
