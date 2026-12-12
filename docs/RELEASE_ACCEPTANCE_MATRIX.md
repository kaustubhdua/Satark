# SATARK release acceptance matrix

**Candidate:** [PR #283](https://github.com/kaustubhdua/Satark/pull/283), the mainline integration branch of PR #283  
**Base:** `main` at `c667c73bd280d9f4b8605824cc7957ef81c04164`  
**Exact final candidate SHA:** see the final PR head and final handover report. Every PASS below must be backed by a workflow run whose `head_sha` equals that final head.  
**Production deployment:** NOT DEPLOYED

Status meanings: **PASS** = evidence-backed; **FAIL** = executed and failed; **BLOCKED** = requires unavailable external setup/approval; **NOT TESTED** = no qualifying test evidence; **N/A** = outside supported scope.

## SATARK File Guard — independent Android release

| Gate | Status | Evidence / limitation |
|---|---|---|
| Source/bridge parity and Python engine tests | PASS | Android File Guard workflow; Python 3.12/3.13 engine and bridge suites |
| Offline/privacy source contract | PASS | Source manifest and built-APK permission checks; no Internet or broad storage permission |
| EMBER2024 provenance | PASS | Pinned Hugging Face revision, Apache-2.0 metadata, APK-split SHA-256/size pins; see [runbook](FILE_GUARD_ACCEPTANCE.md) |
| Debug APK build and signer record | PASS | CI debug-signed evaluation APK; record artifact SHA-256 and certificate from final-head run |
| Unsigned release APK/AAB build | PASS | Build validation only; these artifacts are not production-signed |
| Android 15 x86_64 emulator install, launch, real file scan via system picker, history filters | PASS (CI emulator only, not a physical device) | Emulator job green on 94e0483a; physical-device, signing and upgrade tests are NOT TESTED |
| Physical ARM device install/upgrade | NOT TESTED | Owner/operator device matrix required |
| SAF, Sharesheet, folder grants and revocation on device | NOT TESTED | Physical-device acceptance runbook |
| Offline traffic capture and no-upload verification | NOT TESTED | Requires real device traffic observation |
| TalkBack, 200% font scaling and accessibility | NOT TESTED | Manual device acceptance |
| Production release signing | BLOCKED | Owner-controlled signing key and release process not configured |
| Independent malware accuracy evaluation | NOT TESTED | Hash snapshot is triage only; no certified AV metrics |

**File Guard decision: NOT RELEASE-ACCEPTED** until physical-device, accessibility, privacy traffic and owner-controlled signing evidence is recorded.

## FIRSTLIGHT — independent hosted/native platform release

| Gate | Status | Evidence / limitation |
|---|---|---|
| Native sensor protocol, enrollment and no-store behavior | PASS | API tests for HMAC, nonce, bounded payloads, enrollment and response headers |
| Encryption-key rotation and recovery | PASS | Dry-run/apply/repeat and missing-old-key rollback tests |
| Event identity and DB idempotency | PASS | Unique `(sensor_id,event_id)`, concurrent duplicate/conflict PostgreSQL tests |
| Bounded journal/spool recovery | PASS | Native sensor tests for partial records, restart, checkpoint and retention |
| Native detection rule registry | PASS | 14 registered entries; four native rules have stable IDs, review dates and limitations |
| Browser/Python detection parity | PASS | Generated Python reference fixture and browser regression suite |
| Detection quality metrics (independent) | NOT TESTED | No independently labelled holdout corpus or real-world labelled data |
| Detection behaviour on author-labelled scenarios | PASS (measured) | `docs/DETECTION_EVALUATION.md`; committed `evaluation/detection/results.json` is checked against a fresh run; known misses and false alarms are listed |
| Linux collectors: process lineage/redacted command line, persistence paths, privilege indicators | PASS (unit) | `tests/test_native_sensor_collectors.py`; not run on a live endpoint |
| Signed intelligence packs (File Guard) | PASS (unit) | `tests/test_intel_pack.py`; no real feed or publisher key exercised |
| Model promotion gate and rollback | PASS (unit) | `tests/test_model_promotion.py`; no production promotion performed |
| Native command lost-ack, expiry, at-most-once, restart | PASS | `tests/test_native_command_lifecycle.py` |
| Sensor rotation, revocation, membership removal/demotion, orphan revoke | PASS | `tests/test_firstlight_native_key_lifecycle.py` |
| Filesystem/S3 reconciliation logic | PASS | Filesystem and fake-S3 tests; real bucket remains untested |
| PostgreSQL migrations and RLS | PASS | PostgreSQL CI upgrade and multi-tenant negative tests |
| Runtime/worker/backup role hardening | PASS | Actual non-superuser role assertions; runtime lacks SUPERUSER/BYPASSRLS |
| Isolated PostgreSQL backup/restore drill | PASS | CI restores into an isolated database; not an off-host production restore |
| Durable worker job/lease/retry logic | PASS | API/worker regression tests |
| Native response policy and receipt logic | PASS | Unit/integration tests for fixed schema, expiry, replay and recovery |
| Systemd unit and shell syntax | PASS | `systemd-analyze verify` and shell checks; not live service execution |
| Active first-party runtime boundary | PASS | Automated guard over app, UI, dependencies, deployment and workflow files |
| Live Linux enrollment/telemetry | NOT TESTED | Requires disposable supported Linux endpoint |
| Live nftables response and independent verification | NOT TESTED | Requires disposable Linux host with systemd/nftables |
| Real S3 object-store fault injection | NOT TESTED | Requires owner-controlled bucket and credentials |
| Hosted login, MFA and session recovery | NOT TESTED | Requires hosted identity environment and test identities |
| Worker termination/restart in hosted topology | NOT TESTED | Requires deployed worker and persistent database |
| Off-host backup and isolated restore | NOT TESTED | Requires external backup repository and restore target |
| Multi-replica response ledger | N/A | Current response ledger is explicitly single-host SQLite |
| Production exact-SHA deployment | NOT DEPLOYED | No production change made |

**FIRSTLIGHT decision: NOT RELEASE-ACCEPTED** until live Linux, hosted identity, real object-store, worker recovery and off-host restore gates are completed.

## Evidence links

- [PR #283](https://github.com/kaustubhdua/Satark/pull/283)
- [GitHub Actions runs](https://github.com/kaustubhdua/Satark/actions)
- [Native endpoint installation and acceptance](NATIVE_ENDPOINT_SENSOR.md)
- [Threat model](THREAT_MODEL.md)
- [File Guard Android acceptance](FILE_GUARD_ACCEPTANCE.md)
- [Final completion audit](FINAL_COMPLETION_AUDIT.md)

A PASS in CI is valid only for the exact commit SHA shown in that workflow run. Do not carry a PASS forward to a later SHA without rerunning the relevant workflow.

## Final status (2026-12-11)

Owner-run acceptance steps are listed in [OWNER_ACCEPTANCE_RUNBOOK.md](OWNER_ACCEPTANCE_RUNBOOK.md). Licence screen: [LICENCE_REVIEW.md](LICENCE_REVIEW.md). Container image builds were not run in the build sandbox (registry access blocked); CI runs the FIRSTLIGHT container validation, which passed on the head SHA.

## Update (2026-12-12)

Since the 2026-12-11 status: detection rules moved to version 1.2.0 (slow and distributed guessing, package-build and lone-IRC false-alarm reductions) with a second author-labelled holdout (precision 0.79, recall 0.73 on 15 scenarios; see `docs/DETECTION_EVALUATION.md`); the Linux sensor gained process lineage, redacted command lines, persistence-path and privilege indicators; IP block requests are capped per hour and per sensor and duplicate in-flight blocks are refused; signed intelligence packs, a model promotion gate and synthetic stress sets were added; superseded v1 models and the v1 PDF trainer were removed; a test now fails if the web app calls an API path nothing serves. Nothing in this update changes the NOT RELEASE-ACCEPTED decisions above: they still need the owner-run hardware, signing and hosted checks.

Not implemented (decision, not oversight): additional live response actions (process kill, file quarantine, service control). Each would run with host privileges chosen by a server-approved command and cannot be verified without a disposable Linux host, so they are left out rather than shipped untested. The URL-host model's tendency to flag benign prefixed hostnames is documented in `docs/MODEL_CARDS.md` and is not fixed.
