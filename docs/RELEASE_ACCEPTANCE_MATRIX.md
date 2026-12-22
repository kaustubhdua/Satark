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

Additional live response actions (process kill, file quarantine, service stop) are now implemented, off by default and enabled per host (PR #290, hardened per `docs/reviews/2026-12-13-endpoint-actions-security-review.md`). Their Linux tests run in Ubuntu CI; a live run on a disposable systemd host is **NOT TESTED** and is required before they are enabled anywhere. The URL-host model's tendency to flag benign prefixed hostnames is reduced by `satark-url-full-v1` and the popular-domain rule (see `docs/MODEL_CARDS.md`).

## 2026-12-14 additions (PR #293)

| Gate | Status | Evidence / limitation |
|---|---|---|
| Full-URL model (`satark-url-full-v1`) | PASS | Promotion gate; held-out real deep links, sign-in pages and homepages in `evaluation/url-full-shipped.json`; Python/browser parity test |
| Executable model (`satark-pe-static-v1`) | PASS | Temporal EMBER2024 test in `evaluation/pe_model/`; feature parity on real Windows files |
| Image model (`satark-image-v2`) | PASS (advisory) | Held-out and external tests in `evaluation/image_model_report.json`; never evaluated on real video frames |
| UPI QR warnings and Report it | PASS | Unit tests and `web/tests/upi-report-browser.mjs` |
| Email header analysis and Outlook .msg | PASS | `web/tests/email-headers.test.mjs` (synthetic fixtures) |
| PDF structure table | PASS | Counts match pdfid 0.2.10 on 56 files (`tests/test_pdf_structure_pdfid.py`) |
| Sender headers and lookalike domains | PASS | Unit tests; 0.17% flagged on Majestic top 10k (`evaluation/lookalike-majestic-top10k.json`) |
| Hosted journey (sign-up to MFA, cases, evidence, reports, FIRSTLIGHT) | PASS (local) | `web/tests/hosted-journey.mjs` against a local API, worker and SMTP sink; real SMTP/S3/hosted MFA NOT TESTED |
| Every-control browser test | NOT TESTED | Draft on branch `web/every-button-test-wip` |
| Endpoint actions on a live Linux host | NOT TESTED | Needs a disposable systemd host |

## 2026-12-18 manual local browser observations

These are interactive checks against the local `ops/overnight` worktree, not automated tests, hosted acceptance, or release evidence for other routes.

| Workflow | Observed result | Boundary |
|---|---|---|
| PDF review with `web/tests/synthetic-scanned.pdf` (20.8 KiB, one page) | Local PDF load and structure summary worked. The page reported no selectable text; optional English OCR completed and returned extracted content plus one urgency indicator. | OCR may misread text; the app reported local processing and no upload. This does not establish parser safety or OCR accuracy on other documents. |
| Message analysis with synthetic SBI-lookalike urgency text | Returned a PHISHING triage label, score 90/100 and seven warning signs, with independent-verification guidance. | One harmless synthetic input only; not an accuracy or safety claim. |
| URL inspector | Synthetic `.invalid` SBI-lookalike URL produced a brand-impersonation warning and showed host/path/query-key details. | Page was not visited, DNS-resolved or sent to threat intelligence; one input only. |
| Reports | Browser-only notes generated TXT, JSON, HTML and PDF downloads. | No hosted case/report persistence; generated files were not reopened or tamper-checked. |
| Cases and sign-in | Cases screen reported that an authenticated workspace is required; sign-in form rendered without submitting credentials. | Requires configured hosted identity and workspace membership. |
| Video frames | Two-second synthetic WebM was sampled locally; six frames and hashes were shown with low advisory signals. | No audio analysis or deepfake verdict; one synthetic clip only. |
| Scam Challenge | Level 1 started and one synthetic scenario answer updated score and feedback. | Full challenge progression and cross-session persistence not checked. |
| FIRSTLIGHT | Browser-only workspace and empty evidence ledger loaded; case save remained unavailable before adding evidence. Code review found the picker omitted `.jsonl` although the importer supports it; the picker now advertises JSON, JSONL and CSV. | The format-acceptance regression assertion was added but not run, respecting the request not to run tests. No authenticated case save, real sensor ingestion, hosted storage, worker, response or external verification was available in that session. |
| Linux sensor | Two harmless synthetic SSH failure lines yielded two low-severity detections and export controls. | No real endpoint, installed sensor, FIRSTLIGHT import or live response was exercised. |
| Accuracy page and tool directory | Both loaded; accuracy page described advisory scores and dataset limitations. | Claims and metrics were not independently reproduced in this manual session. |

The manual session did not exercise QR decoding, image analysis, Android, hosted/provider flows, or authenticated persistence. Automated tests were not run by request. Do not carry these observations forward as release acceptance.

## 2026-12-22 automated acceptance (production and localhost)

| Check | Production (`satark-rose.vercel.app`, build `f558ed78`) | Localhost |
|---|---|---|
| `scripts/smoke_hosted_api.py` (23 steps: accounts, MFA, cases, evidence, isolation, sensor signing, investigation queue) | 23/23 | 22/23 on SQLite; the miss is row-level security, which SQLite does not have |
| `web/tests/hosted-journey.mjs` (13 stages, sign-up to disabling MFA) | passed | passed |
| `web/tests/every-control.mjs` | 13 account-independent pages, desktop and 375 px, 536 controls | all 23 pages, desktop and 375 px |
| Investigation worker drain | 1 production job completed with the worker role | queued job completed |

Bugs found and fixed while testing: the sign-in page rendered no form without JavaScript (PR #298), and the
server-rendered form lost typing before the page was interactive (PR #299). Not exercised: email delivery (no SMTP),
live response actions (off by design), the scheduled worker workflow (its secret is not set yet).
