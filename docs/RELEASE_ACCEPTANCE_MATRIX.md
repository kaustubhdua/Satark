# Release acceptance matrix

Code under test: branch `integ/firstlight-native-phase2`, last code commit `de14b668` (docs-only commits follow). Statuses: PASS (ran here), FAIL, BLOCKED (cannot be run in this environment), NOT TESTED, N/A. File Guard and FIRSTLIGHT are accepted separately.

## FIRSTLIGHT

| Gate | Status | Evidence / reason |
|---|---|---|
| Python suite on PostgreSQL 16 | PASS | 581 passed, 5 skipped (skips: PostgreSQL-only or environment-gated tests on other backends) |
| Alembic upgrade to head (`20261208_0014`) on PostgreSQL | PASS | exercised by the idempotency tests |
| Concurrent duplicate upload, DB-enforced idempotency | PASS | PostgreSQL test as `satark_runtime` |
| Evidence reconciliation (filesystem) | PASS | idempotency tests |
| Evidence reconciliation (S3) | FAIL | not implemented; documented |
| Bounded journal, compaction, hash chain | PASS | `tests/test_native_journal_spool.py` |
| Response helper unit tests | PASS | `tests/test_native_response_units.py` |
| nftables apply/verify/expiry in a network namespace | PASS | 5 tests under `unshare -n` as root |
| Response on a disposable Linux host with systemd units | BLOCKED | no systemd host available; operator runbook in `docs/EXTERNAL_ACCEPTANCE_RUNBOOK.md` |
| Command lost-ack / expiry / at-most-once | NOT TESTED | relied on pre-existing tests; not re-verified |
| Sensor key rotation, revocation, membership removal | NOT TESTED | not re-verified |
| Web unit tests, `tsc`, `next build` | PASS | 330 passed; build clean; no lint script exists |
| Browser smoke, axe accessibility | NOT TESTED | browser control unavailable on this plan |
| Container builds, Compose validation | NOT TESTED | not run |
| Dependency audit, secret scan, CodeQL | NOT TESTED | not run locally; CodeQL runs in GitHub Actions |
| GitHub Actions on this SHA | NOT TESTED | pending push and PR |
| Detection precision/recall on a labelled corpus | NOT TESTED | no corpus exists |
| No third-party EDR runtime dependency | PASS | `scripts/check_no_wazuh_runtime.py` |
| Backup/restore drill | NOT TESTED | procedure documented only |
| Live hosted deployment | BLOCKED | live site unreachable from this shell |

## File Guard (Android)

| Gate | Status | Evidence / reason |
|---|---|---|
| Gradle build, unit tests | BLOCKED | no Android SDK |
| Emulator / physical device tests | BLOCKED | no emulator or adb |
| Release signing | BLOCKED | needs owner's keystore |
| Offline/privacy audit of source | NOT TESTED | not completed in this pass |
| Dataset/model evaluation | NOT TESTED | dataset manifest drafted on a separate local branch; PDF trainer token-level leakage measured at 85-89% overlap and not yet fixed |

No File Guard gate is PASS. File Guard is not release-ready on the evidence available.
