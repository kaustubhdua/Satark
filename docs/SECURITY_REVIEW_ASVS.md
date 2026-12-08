# SATARK independent security review protocol

This checklist is for an independent reviewer who did not implement the reviewed control. It is a review plan, not a completed penetration test or certification.

## Standards baseline

- OWASP ASVS 5.0.0 for web application security requirements.
- OWASP Web Security Testing Guide (WSTG) for test methodology.
- OWASP MASVS and MASTG for Android/mobile storage, platform, network, authentication and privacy testing.
- OWASP ZAP passive baseline for a first-pass dynamic review of an isolated candidate deployment.

Official references:
- https://asvs.owasp.org/
- https://owasp.org/www-project-web-security-testing-guide/
- https://mas.owasp.org/MASVS/
- https://mas.owasp.org/MASTG/
- https://www.zaproxy.org/docs/automate/automation-framework/
- https://www.zaproxy.org/docs/docker/baseline-scan/

## Scope and trust boundaries

Review these boundaries separately:
1. Browser-only local workspace and IndexedDB data.
2. Next.js browser/API boundary and Python FastAPI service.
3. Authentication, tenant membership, role authorization and session lifecycle.
4. PostgreSQL runtime role, migrations and backup role.
5. Evidence metadata database, private object storage and presigned transfer.
6. Native sensor agent, privileged response helper socket, response executor and human approval identities.
7. Android SAF/content URIs, temporary files, WorkManager, local database and bundled intelligence.

## Mandatory review areas

### Identity and authorization
- Enumerate every route and API method; verify authentication server-side.
- Build role/action matrix for owner, responder, analyst and viewer.
- Test cross-tenant object IDs, list filters, exports, notes, evidence, report downloads and background workers.
- Test expired/revoked sessions, reset flow, CSRF, CORS, token leakage and rate limiting.
- Confirm service credentials never reach browser bundles or user-visible logs.

### Ingestion and evidence
- Fuzz filename, MIME, magic bytes, path traversal, symlink, archive bomb, nested archive, oversized body, malformed parser input and timeout.
- Verify originals are immutable and hashes are computed at ingress and verified at read/export.
- Verify object-store failures, orphan cleanup, database/object consistency, access audit and retention.
- Test audit-chain deletion, reorder, substitution and privileged-host limitations.

### Android and local analysis
- Inspect merged APK manifest, requested permissions, exported components, intent filters, URI grant handling and backup settings.
- Test content-provider revocation, huge files, corrupt files, malicious parser inputs, temporary file cleanup, background cancellation and reboot.
- Verify no network traffic during offline scan and no original bytes or extracted content in reports/logs.
- Verify supported ABI/API levels and dependency provenance.

### FIRSTLIGHT native response
- Verify the agent holds no capabilities, the helper socket is sensor-user-only, the helper validates strict schema, protected networks and existing nftables state, and verification reads the firewall back.
- Test request binding, requester/approver/executor/verifier separation, expiry, replay, concurrency, unknown outcome, manual reconciliation and endpoint TTL reversal.
- Confirm API submission is not reported as verified containment.
- Verify response is disabled by default and remains disabled in production absent independent lab approval.

### Infrastructure and supply chain
- Review Docker images, root/non-root users, capabilities, network exposure, mounted secrets, backup role privileges, restore path traversal and retention.
- Review lockfiles, SBOM, image provenance, signed artifacts, Dependabot, CodeQL and secret scanning.
- Review logs/metrics/traces for PII, uploaded content, tokens and provider response bodies.
- Test restore, rollback and incident response runbooks.

## Finding record

For each finding capture: unique ID, affected component/version, exact candidate SHA, severity, exploit preconditions, impact, reproducible steps in an authorized environment, redacted evidence, remediation owner, fix commit, regression test, retest result and residual risk acceptance.

No finding is closed by a code comment or a passing unit test alone. Critical/high findings block release unless a documented risk owner explicitly accepts the residual risk.

## Exit criteria

- All in-scope routes/components reviewed.
- No unresolved critical/high findings without explicit risk acceptance.
- All findings have regression tests and independent retest evidence.
- ASVS/MASVS/WSTG coverage matrix records applicable, not applicable and not tested separately.
- Reviewer signs the report and records qualifications and limitations.

## Current status

**UNVERIFIED — no independent security review has been performed by this document's author.** Automated CI and CodeQL results are useful supporting evidence, not independent assurance.
