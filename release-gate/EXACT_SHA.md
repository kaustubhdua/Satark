# Exact-SHA release gate

- Candidate branch: the PR #283 mainline integration branch
- Review PR: [#283](https://github.com/kaustubhdua/Satark/pull/283)
- Base: `main` at `c667c73bd280d9f4b8605824cc7957ef81c04164`
- Candidate SHA: the current PR #283 head; the final handover records the exact SHA after all documentation changes.
- Production deployment: **NOT PERFORMED**
- Merge status: **DRAFT / NOT MERGED**

## Required exact-SHA checks

Before owner approval, verify that all applicable runs below have `head_sha` equal to the current PR head:

1. CI and release-gate consistency.
2. FIRSTLIGHT API CI, including PostgreSQL migration/RLS, idempotency, response, key rotation, backup/restore, systemd and container checks.
3. Web CI, including typecheck, native rule parity, browser regression, production build and route smoke.
4. Android File Guard CI, including merged-manifest privacy check, APK build, signer record and Android emulator install/launch.
5. Security/dependency audit, CodeQL, DAST and production smoke.
6. Native sensor regression tests.

A green run on an earlier SHA is historical evidence only. If any code or workflow changes after a green run, rerun the affected gate on the new PR head. External acceptance remains required as specified in [the acceptance matrix](../docs/RELEASE_ACCEPTANCE_MATRIX.md).

Do not merge or deploy from this document. The repository owner must explicitly approve those actions.
