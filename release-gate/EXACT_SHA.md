# Exact-commit release gate

This manifest is a deliberate trigger for a coordinated full-stack validation. The Android File Guard, FIRSTLIGHT API, Web CI, general CI, CodeQL and Phase 0 inventory workflows must all evaluate the same candidate SHA.

## Candidate validation contract

- The CI run set must show the exact same commit SHA for every workflow.
- All required jobs must complete successfully; neutral, skipped, cancelled, pending or missing checks are not green.
- Android CI must build the APK, run offline engine tests, and pass the emulator launch/accessibility smoke test.
- FIRSTLIGHT CI must run the native sensor, agent and response-executor tests, PostgreSQL integration and isolated pg_dump/pg_restore drill, production Compose validation, and container build/import checks. The dedicated Restic backup image must also build successfully and prove that its pg_dump client matches the production PostgreSQL 16 major version.
- Web CI must pass type-checking, tests, dependency audit, production build, browser smoke and accessibility checks.
- General CI must pass tenant isolation, authenticated case/evidence/report workflows, backup archive round-trip tests and browser checks.

The manifest itself does not claim any environment-dependent acceptance test. Physical Android, a disposable Linux endpoint running the native sensor, and a public production host still require separate operator evidence.


## Latest response adapter gate

The direct-response CLI is preview-only. Real actions are available only through the authenticated FIRSTLIGHT case approval API, which queues fixed, allowlisted commands for the native endpoint agent. The only supported action is a time-bounded nftables source-IP block.


## PostgreSQL role hardening

The dedicated backup role is NOINHERIT and BYPASSRLS. It has explicit read privileges for backups and membership only for controlled restore ownership transfer; the API runtime role does not receive BYPASSRLS or backup credentials.


## Agent allowlist intersection

Account disable is not currently supported or advertised. The current adapter allowlists only the time-bounded Linux firewall-drop action; do not add account disable until a separate reversible implementation and disposable-agent acceptance test pass.


## Regression cleanup

The response-action test suite validates the native guardrails, the response ledger test asserts numeric agent binding, and the archive includes the SQLite response-ledger snapshot helper.

## Provider independence invariant

- The runtime source, dependency manifests, container configuration, Android app source, web source, and deployment configuration must remain free of Microsoft Defender/Entra SDKs, endpoints, OAuth credentials, and provider-specific response actions.
- The CI boundary scan covers the complete web app (including build configuration), Android sources and Gradle manifests, Python services/scripts, container/deployment configuration, and GitHub workflow definitions.
- `scripts/check_no_microsoft_runtime.py` enforces this invariant in FIRSTLIGHT API CI. Historical migration documentation may describe the removal; it is not a runtime dependency.
- FIRSTLIGHT endpoint telemetry and response are first-party (native sensor and agent). No third-party endpoint platform is a runtime dependency; copying third-party rules or source is not permitted.

## Off-host backup gate

- The production backup profile uses the open-source Restic client and refuses to report success unless the encrypted archive is uploaded to a separately configured repository and the repository check completes.
- The remote repository password must be held outside the host and outside Git; the backup container receives it as a read-only secret.
- A successful CI pg_dump/pg_restore test is not proof that the production S3-compatible repository or independent recovery host is configured. Record a real restore drill before production acceptance.


## Separate product acceptance records

File Guard and FIRSTLIGHT are separate products with separate release decisions. A green Android build must never be used as evidence that FIRSTLIGHT hosted persistence, tenant isolation, endpoint ingestion or response works. Likewise, a successful FIRSTLIGHT API test does not prove Android file scanning accuracy or physical-device behavior.

### SATARK File Guard acceptance

Record against the exact APK/source SHA:
- Android unit tests, offline engine tests, APK build and emulator launch/accessibility result.
- Physical-device matrix: supported Android versions/OEMs, Share-to-SATARK, picker/SAF permission grant and revocation, reboot/Doze behavior, large-file limits and scan history.
- Independently labelled benign/malicious file evaluation, false-positive/false-negative rates, supported formats, dataset license/provenance and limitations.
- Verify the Android app has no network permission or background upload path; confirm temporary file cleanup and local evidence integrity.
- APK signing identity, release artifact SHA-256 and upgrade/install test.

Current boundary: CI/emulator evidence is not physical-device acceptance or commercial malware-detection assurance.

### FIRSTLIGHT acceptance

Record separately against the exact API/web/worker/container SHA:
- Hosted backend: provisioned PostgreSQL, migrations, real auth/MFA/email, tenant isolation, persistent evidence storage, worker lease/retry/recovery, backup and isolated restore.
- Native sensor: disposable Linux endpoint, signed HTTPS batch, tenant/case/actor binding, event persistence, deduplication, retry/checkpoint recovery, cross-tenant rejection and investigation output.
- Response: the native block-ip helper is implemented and unit-tested, but it has not been exercised on a disposable Linux host from this repository's CI. Keep response disabled on any endpoint until that acceptance run (nftables rule installed, expires after its TTL, rejected for private/loopback/allowlisted addresses, ledger entry written) is recorded. Never describe HMAC-authenticated telemetry as proof of endpoint integrity.
- Record deployment topology, external service dependencies, exact test identities (redacted), evidence IDs/digests, logs, failure/recovery results and operator sign-off.

Current boundary: the native Linux path is an early telemetry collector for configured authentication logs and file-integrity paths. It also snapshots processes and network connections. It is not kernel-level EDR, not Windows/macOS coverage, and its response capability is limited to one reversible firewall action. The hosted backend and live native sensor path remain unaccepted until the external tests above pass.
