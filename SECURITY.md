# Security Policy

## Supported versions

Security fixes target the default branch. SATARK is a security-assistance project under active development; do not treat it as a certified antivirus, SIEM, forensic evidence vault, or production-ready managed service. Deployment suitability depends on the selected operating mode and the operator's controls.

## Reporting a vulnerability

Please do not disclose vulnerabilities in public issues. Use GitHub's **Report a vulnerability** feature (Security tab) for a private report. Include the affected commit, reproducible steps, impact, and a suggested mitigation where possible. Do not include real credentials, personal data, malware samples containing private data, or production evidence in a report.

## Security boundaries by operating mode

### Browser-only Next.js mode

- Analysis and workspace data are stored in the current browser profile; this mode does not provide server-side user accounts, cross-device synchronization, or server-side tenant isolation.
- Clearing browser storage or losing the profile can remove local data. Export backups and keep them in a protected location.
- The analysis API is bounded and uses deterministic local rules plus optional self-hosted Ollama. A process-local limiter is defense in depth, not a distributed abuse control.
- Do not submit confidential or regulated data to a public deployment unless its data handling and hosting controls have been reviewed.

### Self-hosted FIRSTLIGHT / SATARK API mode

The FastAPI backend implements account registration and sign-in, Argon2 password hashing, opaque server-side sessions whose raw tokens are not stored in the database, session rotation/reuse detection, workspace membership and role checks, and optional TOTP MFA and email verification. The production Compose configuration enables mandatory MFA and email verification by default. The browser uses same-origin API calls and an HttpOnly, SameSite=Lax session cookie; unsafe cookie-authenticated requests are checked against the expected origin.

For PostgreSQL deployments, reviewed Alembic migrations install forced row-level security on tenant-scoped tables. The API readiness check verifies the expected migration revision, RLS flags, policy count, and tenant-access function. **SQLite local mode does not provide PostgreSQL row-level security** and must not be used as a substitute for production multi-tenant isolation.

The separate FIRSTLIGHT investigation endpoint requires a configured `FIRSTLIGHT_API_TOKEN` of at least 32 characters. Do not expose it directly to browsers or put it in a public client bundle.

### Legacy Streamlit entry point

`satark.py` and `Dockerfile.streamlit` remain a separate legacy application. The account/session and PostgreSQL tenant controls described above belong to the FastAPI self-hosted API and do not automatically protect a separately exposed Streamlit process. Do not publish the Streamlit port to an untrusted network without an independently enforced authentication boundary, network restriction, and a separate security review. The supported production Compose topology does not expose a Streamlit service.

### Android File Guard

The Android manifest intentionally has no Internet permission. File access is limited to user-selected/shared content and explicit Storage Access Framework grants. Folder rescans use WorkManager and are best-effort, not guaranteed real-time monitoring. Native YARA is not bundled in the Android app. Physical-device sharing, permission-revocation, OEM background and low-memory behavior still require device QA.

## Deployment checklist

- [ ] Deploy only an exact commit whose required CI, CodeQL and release checks have completed successfully.
- [ ] Use the production Compose topology with PostgreSQL, reviewed Alembic migrations, a separate runtime database role, forced RLS, and the health/readiness endpoint passing.
- [ ] Set unique high-entropy values for `POSTGRES_PASSWORD`, `SATARK_RUNTIME_DB_PASSWORD`, `SATARK_BACKUP_DB_PASSWORD`, `FIRSTLIGHT_API_TOKEN`, a stable Fernet `FIRSTLIGHT_SENSOR_ENCRYPTION_KEY` and a stable Fernet `SATARK_MFA_ENCRYPTION_KEY` using a secret manager or protected secret files. Never commit them.
- [ ] Keep `SATARK_REQUIRE_MFA=true` and `SATARK_REQUIRE_EMAIL_VERIFICATION=true` unless an explicit, documented risk decision justifies otherwise. Configure SMTP and the canonical HTTPS `SATARK_PUBLIC_BASE_URL`.
- [ ] Terminate TLS at the trusted edge, set the correct trusted-proxy configuration, restrict direct access to the API and database, and verify secure session cookies through the real proxy.
- [ ] Apply distributed edge rate limits to public analysis, authentication, upload, and other expensive endpoints. Process-local throttles do not protect multiple workers/replicas.
- [ ] Keep sensor keys in the endpoint secret store (root-owned, mode 0600) and enroll one sensor per host. Configure protected management/API/VPN networks before enabling response. Live response is disabled by default and requires a recorded disposable-host acceptance run before enablement.
- [ ] Keep evidence storage outside the web root with least-privilege filesystem permissions or a private S3-compatible bucket. Configure encryption and access policy at the storage provider. SHA-256 checks detect content changes; they do not independently prove source authenticity or make a privileged administrator unable to rewrite data.
- [ ] Configure independent off-host encrypted backups and complete a restore drill, including database, evidence objects, response ledger, keys, and documented recovery ownership.
- [ ] Enforce outbound egress restrictions. URL fetching pins DNS-resolved public IPs, validates redirects, restricts ports and bounds response sizes; egress filtering remains defense in depth.
- [ ] Keep uploaded files and parser workloads bounded. The self-hosted evidence upload route currently accepts at most 4 MiB and checks basic magic bytes for supported MIME types; these checks are not malware scanning or full format validation.
- [ ] Keep the standalone Streamlit service private or retired; do not assume FastAPI authentication protects it.
- [ ] Review dependency and container scan results, secrets, logs, retention, monitoring, incident response and rollback procedures.
- [ ] Complete the [production deployment runbook](docs/PRODUCTION_DEPLOYMENT.md), [backup/restore runbook](docs/PRODUCTION_BACKUPS.md), and exact-commit release acceptance. Test the live deployment using a clean, unauthenticated client and separate tenant identities.

## Verification status

A passing unit-test workflow is not a penetration test or proof of production security. Native sensor ingestion and response require a disposable Linux endpoint; PostgreSQL RLS requires a real migrated PostgreSQL deployment and distinct tenant identities; backups require an independent destination and restore drill; Android sharing/background behavior requires physical devices. Record each as implemented, locally tested, integration-tested, or production-verified—never infer live verification from mocks or configuration templates.
