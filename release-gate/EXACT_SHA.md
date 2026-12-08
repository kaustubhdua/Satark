# Exact-SHA release evidence

This file is an operator record, not a substitute for GitHub Actions evidence.

## Release candidate

- Repository: `kaustubhdua/Satark`
- Candidate branch: `codex/satark-mainline-integration`
- Candidate commit: update after the final code/documentation commit.
- Production deployed SHA: NOT DEPLOYED / NOT VERIFIED.
- Approval: repository owner sign-off required.

## Required workflows

For the exact candidate SHA, verify completed success for:

1. CI
2. FIRSTLIGHT API CI
3. Web CI
4. Android File Guard
5. CodeQL
6. Dependency/security audit
7. Production smoke (only when that exact SHA is deployed to the approved environment)

Record each workflow run URL and `head_sha`. A green workflow for an earlier commit does not satisfy this gate.

## Separate external evidence

### File Guard
- Release APK SHA-256 and signer:
- Device model / Android version:
- Offline/privacy and network inspection:
- SAF / Sharesheet / folder grants:
- Scan cancellation / recovery:
- Dataset provenance and held-out evaluation:

### FIRSTLIGHT
- PostgreSQL migration and RLS:
- Multiple-tenant negative tests:
- Real Linux sensor enrollment and telemetry:
- Native response systemd/nftables acceptance:
- Evidence object-store persistence and reconciliation:
- Worker restart / retry / dead-letter:
- Hosted login / MFA:
- Off-host backup and isolated restore:
- Production deployment identity and rollback:

## Release decision

- File Guard: NOT ACCEPTED until its independent evidence is complete.
- FIRSTLIGHT: NOT ACCEPTED until its independent evidence is complete.
- Production deployment: requires explicit repository-owner approval.
