# SATARK + FIRSTLIGHT — Independent Completion Audit & Evidence Plan

**Audit date:** 2026-12-06  
**Audited branch:** `main`  
**Observed tree commit:** `7533dd326bf5296e06c7a0d144ef21329823f39c`  
**Repository:** https://github.com/kaustubhdua/Satark  
**Production alias observed:** https://satark-rose.vercel.app  
**Status:** Independent repository and public-page inspection. This is not a certification, penetration test, physical-device test, or proof of live Wazuh operation.

> This document deliberately separates source-code facts, CI evidence, public deployment observations, and tests that still require an authorized environment. Never convert a skipped, mocked, unavailable, or unconfigured integration into a PASS.

---

## 1. Executive assessment

SATARK is no longer a single small application. The repository contains an offline Android file-inspection product, a browser-based security triage workspace, a self-hosted FIRSTLIGHT investigation API and worker set, Wazuh integration/response adapters, local analysis/model code, deployment and backup tooling, and multiple test suites.

The codebase has substantial engineering investment. The remaining work is less about adding more features and more about proving that the existing product is coherent, maintainable, secure, deployable, and genuinely usable end-to-end.

### Current repository facts observed

| Observation | Result |
|---|---:|
| Repository visibility | Public |
| Default branch | `main` |
| Repository size reported by GitHub | 8,903 KB |
| Files in recursive Git tree | 597 |
| Tracked files under `docs/` | 85 |
| Tracked files under `web/docs/` | 3 |
| GitHub Actions workflow files | 15 |
| Legacy Streamlit entry point | `satark.py` |
| Legacy Streamlit UI modules | `ui/` |
| Streamlit Dockerfile | `Dockerfile.streamlit` |
| Android app | Kotlin / Jetpack Compose / Chaquopy |
| Web app | Next.js 15 / React 19 / TypeScript |
| FIRSTLIGHT backend | FastAPI / SQLAlchemy / PostgreSQL or SQLite |
| Release tag found | `v0.1.0`, debug-signed evaluation APK |

These counts are from the Git tree, not estimates. The tree response was not truncated.

### High-confidence strengths from source and existing project evidence

- The README documents the Android app's offline/privacy boundary and explicitly says it cannot read private WhatsApp/Telegram databases.
- The web product communicates uncertainty and does not equate a missing signal with safety.
- FIRSTLIGHT has a documented separation between investigation and guarded endpoint response.
- The codebase includes separate workflows for Android, web, API, general CI, CodeQL, security audits, DAST, production smoke and release acceptance.
- The public homepage is reachable and renders the product's primary navigation and product overview.
- A release artifact is labelled as a debug-signed evaluation build rather than a Play Store release.
- The README explicitly distinguishes browser-only mode from self-hosted persistence and live Wazuh integrations.

### Main blockers before calling the whole project complete

1. A real, repeatable FIRSTLIGHT deployment acceptance run with tenant-separated identities and durable storage.
2. Real Wazuh ingestion and safe response acceptance against disposable, authorized lab agents.
3. Physical Android device testing, not only build/emulator CI.
4. Full interactive browser acceptance on the deployed Vercel site, including every route, control, output, error path and persistence boundary.
5. A single source of truth for the product architecture, release status, documentation and acceptance evidence.
6. A deliberate decision on the legacy Streamlit product and stale workflow/docs rather than deleting code solely because it looks old.
7. Model evaluation on independently labelled, legally usable, non-synthetic holdout data with leakage analysis and operational thresholds.
8. Dependency, licence, backup/restore, accessibility and security verification that is attached to the exact release commit.

---

## 2. Public production observation

The public URL inspected was `https://satark-rose.vercel.app/`.

The page returned rendered homepage content including:

- SATARK navigation and workspace links.
- Investigate, Tools & status, FIRSTLIGHT, Academy, Cases, Reports and Sign in navigation.
- The product statement “Pause the panic” / signal-led triage positioning.
- FIRSTLIGHT's evidence-led incident workspace positioning.
- The five investigation stages: integrity, triage, detection/correlation, timeline, verification/gaps.
- Tool entry points for QR, PDF, image, video, cases/reports and native endpoint sensor.
- Explicit limitations: links are not opened automatically; image metadata is not an authenticity verdict; no match does not prove safety; persistence depends on configured storage.

**Important limitation:** the public page inspection is a read-only fetch. It is not equivalent to opening the website in a real interactive browser, submitting forms, clicking all controls, authenticating, uploading files, testing local storage, or verifying the production backend. Those are mandatory in the browser acceptance plan below.

### Production deployment acceptance

The repository contains `.github/workflows/production-smoke.yml`. Its production smoke is designed to run on successful production deployment status, scheduled execution, or manual dispatch. The pull-request event validates the smoke script contract and skips the live smoke job. Therefore, a green pull-request contract job alone is not evidence that the deployed site passed the production smoke.

The smoke workflow itself checks route markers, security headers, backend mode, unauthenticated API behavior, health/version endpoints, current commit identity and configured FIRSTLIGHT proxy readiness. It also contains a synthetic harmless input check. Keep this distinction explicit in release reports.

### Production browser test checklist

Run against the exact deployed production URL and record the deployed SHA before testing.

- [ ] Homepage renders without hydration/runtime errors.
- [ ] Navigation works at desktop, tablet and mobile widths.
- [ ] Every route linked from the homepage loads directly and after in-app navigation.
- [ ] Browser console has no uncaught errors or unhandled promise rejections.
- [ ] No horizontal overflow at 320, 360, 390, 768, 1024 and 1440 CSS px.
- [ ] Keyboard-only navigation reaches every control in a logical order.
- [ ] Focus is visible and never trapped unexpectedly.
- [ ] Reduced-motion preference is respected.
- [ ] Loading, empty, success, warning, unsupported-input, timeout and error states are legible.
- [ ] Every upload/paste input has size/type limits and useful validation.
- [ ] No URL is fetched/opened automatically by the analysis workflow.
- [ ] No file is uploaded unless the feature and consent explicitly require it.
- [ ] Browser-only mode keeps data in the current browser profile and explains export/backup limitations.
- [ ] Hosted mode persists only after authentication and tenant authorization.
- [ ] Refresh, new tab, sign-out/sign-in and browser restart behavior matches the stated persistence mode.
- [ ] Report exports open in standard viewers and match their displayed content.
- [ ] Invalid/tampered report snapshots are rejected visibly.
- [ ] Security headers are present on all relevant routes and API responses.
- [ ] Production `/api/version` matches the release commit exactly.

---

## 3. Repository hygiene and architecture findings

### 3.1 Documentation inventory

The current tree still has 85 tracked files under `docs/`, plus three under `web/docs/`. A large documentation count is not automatically a defect: security systems need architecture, runbooks, threat models, model cards, provenance, acceptance evidence and incident procedures.

The problem is duplication, conflicting status, stale plans and documents that are presented as current without a current owner or exact commit.

**Required action: classify, do not blindly delete.**

For each document, assign one of:

- `canonical`: maintained, linked from README or runbooks.
- `historical`: preserved as dated evidence, clearly marked non-current.
- `generated`: reproducible output, preferably stored as CI artifact rather than hand-maintained.
- `superseded`: replace with a pointer to the canonical document, then remove only after references are updated.
- `delete-candidate`: demonstrably unused, duplicated, misleading or obsolete after reference search.

Before deletion:
1. Search all source, workflow, README, docs and scripts for incoming references.
2. Confirm no workflow, package script, release gate or deployment job depends on the path.
3. Preserve legally or operationally required evidence.
4. Update the canonical index and links.
5. Run link checking and the complete relevant CI.
6. Review the deletion diff independently.

### 3.2 Legacy Streamlit product

The tree still contains:
- `satark.py`
- `ui/` (multiple UI modules)
- `Dockerfile.streamlit`
- `.streamlit/config.toml`
- root `requirements.txt`

Do not delete these files until the following dependency investigation is complete:
- Search workflows, Docker Compose, Render/Vercel configuration, scripts, docs and badges for Streamlit references.
- Check whether a public deployment still points at the Streamlit entry point.
- Identify whether any capability exists only in the Streamlit application.
- Compare data formats, report formats and feature parity with the Next.js workspace.
- Decide whether Streamlit is a supported secondary interface, a deprecated product, or removable legacy.

If deprecated, add a migration/deprecation notice, archive essential behavior tests and remove the deployment path in a dedicated PR. Do not remove the Python detection engine or shared logic merely because the old UI is Streamlit.

### 3.3 Old workflow and Track 1 artifacts

The tree still includes:
- `.github/workflows/phase0-inventory.yml`
- `.github/workflows/satark-track1-acceptance-preflight.yml`
- `scripts/generate-phase0-inventory.mjs`
- `scripts/satark_track1_acceptance_preflight.py`
- `scripts/firstlight_track1_demo.py`
- `tests/test_firstlight_track1_scenario.py`
- `tests/test_satark_track1_acceptance_preflight.py`
- `docs/PHASE0_REAL_BASELINE.md`
- `release-gate/EXACT_SHA.md`

A particularly important coupling to review: the current release-gate workflow requires a successful workflow run named **“Phase 0 inventory”** for the exact release commit. If the inventory workflow is removed or renamed without updating the release gate, release acceptance will fail or become impossible. Either retain and modernize it as a meaningful inventory gate, or remove the dependency from the release gate in the same reviewed change.

### 3.4 README accuracy

The README is detailed and makes useful distinctions, but it is long and contains many links into the documentation corpus. It should become the concise product entry point, not the only place where operational details live.

Required README sections:
- What SATARK and FIRSTLIGHT are.
- Product boundaries and threat model summary.
- Browser-only vs self-hosted feature matrix.
- Android offline behavior and permission limits.
- Quick start for each supported deployment mode.
- Supported integrations and exact tested versions.
- Test commands and current status links.
- Model cards and dataset provenance.
- Security reporting and licence.
- Clear “not production-ready until” acceptance list.

All model numbers must be regenerated from the current model cards/evaluation artifacts. Do not hand-edit AUC/recall numbers without validating the underlying artifact, dataset, split and evaluation command.

---

## 4. FIRSTLIGHT — end-to-end feature acceptance

FIRSTLIGHT is the highest-value integration surface and must be tested as a real case-management and incident-response workflow, not merely as a collection of API endpoints.

### 4.1 Identity, workspace and tenant isolation

Create at least two isolated tenants and the following identities in a private test deployment:

| Identity | Tenant | Role | Expected scope |
|---|---|---|---|
| Alice | Red | Owner/admin | Full Red workspace |
| Bob | Red | Analyst | Assigned Red cases and permitted actions |
| Carol | Red | Read-only reviewer | Read-only permitted records |
| Dave | Blue | Owner/admin | Full Blue workspace |
| Eve | Blue | Analyst | Blue records only |

Acceptance cases:
- [ ] Signup/invitation and login behavior are correct for configured mode.
- [ ] Session expiry, refresh, logout and revoked-session behavior are correct.
- [ ] MFA enrollment, challenge, recovery and reset paths are tested if enabled.
- [ ] A Red user cannot list, read, create, update, delete, export or verify Blue resources.
- [ ] Cross-tenant IDs supplied in URLs, JSON bodies, query parameters and nested references are rejected.
- [ ] Role restrictions are checked server-side, not merely hidden in the UI.
- [ ] Membership removal revokes access on the next authorized request.
- [ ] Database row-level or equivalent tenant scoping is verified using a non-owner application DB role.
- [ ] Concurrent updates do not silently overwrite evidence or case history.
- [ ] Idempotency/retry behavior is tested for create/import/submit operations.
- [ ] Error responses do not disclose another tenant's existence or private metadata.

### 4.2 Case lifecycle

Run the complete lifecycle from a clean database:

1. Create workspace.
2. Create case with a unique external reference.
3. Add description, severity, status and tags.
4. Add analyst and reviewer memberships/assignments.
5. Add notes, including empty, long, Unicode and markup-shaped input.
6. Upload or import a sanitized evidence file.
7. Verify the original file digest and metadata.
8. Run evidence triage and deterministic investigation.
9. Review findings and evidence references.
10. Build a timeline with mixed source timestamps and time zones.
11. Record unknown/missing timestamps instead of inventing values.
12. Generate a report snapshot.
13. Export the report and verify its digest.
14. Reload the case after API and worker restart.
15. Sign out/in and verify access is still scoped.
16. Close/reopen/archive the case according to supported lifecycle.
17. Export a case package and independently verify every included hash.

Negative cases:
- Empty, oversized, truncated, malformed, encrypted and unsupported input.
- Duplicate upload and repeated import.
- Wrong digest and tampered stored bytes.
- Missing source timestamps and contradictory timestamps.
- Duplicate external event IDs.
- User loses permission during an in-flight operation.
- Worker crashes between processing and acknowledgement.
- Database unavailable during report creation.
- Object storage unavailable during evidence retrieval.

### 4.3 Evidence integrity and chain-of-custody boundaries

- [ ] Original evidence is preserved separately from normalized/derived records.
- [ ] SHA-256 is calculated over the exact received bytes.
- [ ] File size, media type, source, collection time and uploader are recorded where known.
- [ ] Unknown values remain explicitly unknown.
- [ ] Every transformation records tool/version and output digest.
- [ ] A failed integrity check quarantines the item from downstream findings.
- [ ] Hash-chain verification detects edits, deletion and reordering in the covered ledger.
- [ ] Export/import preserves and re-verifies the integrity metadata.
- [ ] Evidence deletion/retention follows an explicit policy and creates an audit event.
- [ ] Report text distinguishes integrity verification from authenticity, provenance and legal chain-of-custody claims.

A hash proves byte equality relative to a known digest. It does not prove who created the file, where it came from, whether the original source was truthful, or whether custody was uninterrupted before collection.

### 4.4 Investigation engine and AI specialists

- [ ] Every deterministic rule has a stable ID, version, rationale and test fixture.
- [ ] Every finding references the exact evidence/event IDs that support it.
- [ ] Contradictory evidence is preserved and surfaced.
- [ ] Confidence and severity have documented meanings and are not conflated.
- [ ] Unknown/insufficient-evidence states are first-class outputs.
- [ ] Re-running the same deterministic input yields stable output (unless versioned rules change).
- [ ] Prompt injection inside evidence is treated as untrusted data.
- [ ] AI output cannot create, approve or execute response actions.
- [ ] AI claims must cite evidence IDs or be marked unsupported.
- [ ] Hallucination, refusal, timeout, unavailable model, malformed JSON and token-limit paths are tested.
- [ ] Model-off mode retains the complete deterministic investigation path.
- [ ] Evaluation uses held-out cases with source/campaign separation where applicable.

### 4.5 Wazuh telemetry and response

Run only in an authorized isolated lab with disposable agents. Do not use production endpoints or real user accounts for destructive response tests.

**Telemetry acceptance**
- [ ] Authenticated connection to the supported Wazuh Manager API.
- [ ] Version compatibility check against the pinned adapter version.
- [ ] Read-only credentials used for Indexer search.
- [ ] Explicit agent allowlist enforced server-side.
- [ ] Pagination, query bounds and time-window limits enforced.
- [ ] Checkpoint survives worker restart.
- [ ] Duplicate events are idempotently deduplicated without losing source identity.
- [ ] Source event timestamp and ingestion timestamp remain distinct.
- [ ] Clock skew and out-of-order events are handled.
- [ ] Wazuh API unavailable, rate-limited and partially failing states are visible.
- [ ] Raw source snapshots and their digests are retained according to policy.

**Guarded response acceptance**
- [ ] Response disabled by default.
- [ ] Only fixed, allowlisted actions are accepted.
- [ ] Only validated target types and explicitly allowlisted agents are accepted.
- [ ] Requester, approver, executor and verifier are distinct identities where policy requires.
- [ ] Approver cannot approve their own request.
- [ ] Approval binds to the exact tenant, case, target, action, expiry and request digest.
- [ ] Expired, altered, replayed, duplicate and out-of-order approvals are rejected.
- [ ] Executor is a separate process/identity with minimum permissions.
- [ ] Provider submission is recorded separately from provider acceptance.
- [ ] Provider acceptance is recorded separately from endpoint state verification.
- [ ] Ambiguous timeout is reported as unknown, never as successful containment.
- [ ] Endpoint state is independently checked after action.
- [ ] Reversal/restore procedure is verified in the disposable lab.
- [ ] Audit ledger records the full request/approval/execution/verification chain.

### 4.6 Durable jobs and recovery

- [ ] Queue records survive process restart.
- [ ] Lease expiry and abandoned-job recovery work.
- [ ] Retry limits and exponential backoff are bounded.
- [ ] Poison jobs move to a visible dead-letter/error state.
- [ ] Duplicate deliveries do not duplicate evidence or response actions.
- [ ] Cancellation semantics are explicit.
- [ ] Worker shutdown drains or safely releases active work.
- [ ] Health/readiness endpoints distinguish process health from dependency readiness.
- [ ] Database migrations work from a clean DB and from the last supported schema.
- [ ] Backup and restore is tested against a real isolated PostgreSQL instance.
- [ ] Restore includes evidence object storage and encryption keys, not only database rows.
- [ ] Recovery point and recovery time are measured and documented.

---

## 5. Android File Guard — device acceptance

The README says Android scans only files the user explicitly selects, shares or grants via SAF. Preserve this least-privilege contract.

### 5.1 Build and installation
- [ ] Debug build succeeds from a clean checkout using the pinned Gradle/JDK/SDK setup.
- [ ] Release build configuration is reproducible.
- [ ] APK/AAB signing identity and certificate fingerprints are documented.
- [ ] Supported ABI list matches the packaged native libraries.
- [ ] Minimum SDK and target SDK are verified.
- [ ] Install, upgrade, downgrade and uninstall behavior are checked.
- [ ] App launches on a physical low/mid-range Android device and a supported emulator.

### 5.2 User flows
- [ ] Cold start and first-run explanation.
- [ ] File picker: valid file, unsupported file, cancelled picker and revoked grant.
- [ ] Sharesheet: file shared from Downloads, browser, file manager and at least one messaging app.
- [ ] Multiple shared items: partial success, cancellation and explicit per-item status.
- [ ] Folder grant: grant, scan, revoke, restart and re-grant.
- [ ] Empty folder, nested folders, large folder and unreadable item.
- [ ] Scan progress, cancel, background/foreground transition and process death.
- [ ] History: open, filter, clear according to policy, export and verify.
- [ ] Evidence report: open/share/export and verify digest.
- [ ] Dataset import: valid pinned snapshot, wrong digest, wrong schema, wrong provenance, truncated DB and unsupported version.
- [ ] Notifications: permission denied, granted, channel settings and disabled notifications.
- [ ] WorkManager: scheduling, reboot persistence, Doze delay, battery restriction and retry.
- [ ] Cleanup: temporary files removed after success, exception, cancellation and process death.
- [ ] Accessibility: TalkBack labels, touch target size, focus order, font scaling and contrast.
- [ ] Localization: long strings, RTL safety where supported, and Indic glyph rendering.
- [ ] Rotation, multi-window and small-screen layouts.
- [ ] App upgrade preserves valid history and dataset state.

### 5.3 Security/privacy
- [ ] Verify no INTERNET permission is present in the final merged manifest.
- [ ] Verify no analytics/telemetry SDK or network request is made by the scanner.
- [ ] Verify no private messaging-app storage is accessed.
- [ ] Verify no file is executed, modified, uploaded or automatically deleted.
- [ ] Verify SAF URI permissions are handled and released correctly.
- [ ] Verify temporary file names/paths do not expose original sensitive names unnecessarily.
- [ ] Verify logs do not contain file contents or sensitive metadata.
- [ ] Verify file-size, archive, parser and time bounds.
- [ ] Verify malformed files cannot crash the app or exhaust memory.
- [ ] Verify app data backup policy does not leak evidence unexpectedly.
- [ ] Verify local database integrity and migration behavior.

### 5.4 Real-device test matrix

At minimum, test:
- One supported x86_64 emulator.
- One physical Android device on current supported Android version.
- One physical device on the minimum supported Android version if available.
- One low-memory/low-storage profile.
- One OEM battery-restriction profile.

Capture device model, Android version, ABI, build SHA, APK SHA-256, test case ID, result, screenshot/log reference and tester. A CI emulator launch is useful but cannot replace real Sharesheet, SAF, OEM, battery, reboot and physical storage behavior.

---

## 6. Web feature-by-feature interactive test inventory

The public homepage and source indicate these route families. Discover the exact route inventory from the Next.js `web/src/app` tree before execution; add any routes found there to this list rather than assuming this is exhaustive.

### 6.1 Homepage and navigation
- [ ] Header logo and all navigation items.
- [ ] Mobile menu open/close, Escape, outside click and route navigation.
- [ ] Mission selection control and each selectable mission.
- [ ] All hero and bento cards.
- [ ] Capability map links.
- [ ] Service readiness section loading/error/unknown states.
- [ ] Footer and legal/security links.
- [ ] Browser back/forward and direct URL loads.

### 6.2 Investigation / message / URL
- [ ] Empty input.
- [ ] Valid ordinary text.
- [ ] Clearly suspicious test fixture.
- [ ] Unicode, emoji, long text, newline and punctuation.
- [ ] URL with punycode, IP literal, unusual port, credentials, fragment, query, Unicode domain and malformed scheme.
- [ ] Multiple URLs in one message.
- [ ] Very long input and oversized input.
- [ ] Paste, clear, submit, retry and copy controls.
- [ ] Result score, explanation, evidence/signals, uncertainty and next steps.
- [ ] No automatic URL navigation or network fetch.
- [ ] Error, timeout and offline behavior.

### 6.3 QR investigation
- [ ] Camera permission granted/denied/unavailable.
- [ ] Image upload with valid QR, no QR, multiple QR and malformed QR.
- [ ] Native decoder and fallback decoder.
- [ ] Plain text, URL, Wi-Fi, contact and unsupported payload types.
- [ ] Destination displayed as text only.
- [ ] Copy/export controls.
- [ ] No automatic destination opening.

### 6.4 PDF/document review
- [ ] Valid text PDF, scanned PDF, empty PDF, encrypted PDF and malformed PDF.
- [ ] Plain text, unsupported file, large file and truncated upload.
- [ ] Multi-page, long unbroken token, CJK/Indic/emoji and markup-shaped text.
- [ ] Extraction limits and worker timeout.
- [ ] OCR availability is reported honestly; unsupported OCR is not silently claimed.
- [ ] Source SHA-256 stable across repeated runs.
- [ ] Download/export, PDF viewer compatibility and error visibility.
- [ ] No document content sent to a third party without explicit policy and consent.

### 6.5 Image review
- [ ] JPEG, PNG, WebP and unsupported format.
- [ ] Metadata present, absent, malformed and oversized.
- [ ] EXIF orientation and timestamp handling.
- [ ] Image dimensions/pixel bombs and memory bounds.
- [ ] Fingerprint repeatability.
- [ ] Metadata is never presented as proof of authenticity.
- [ ] Clear/reset/export controls.

### 6.6 Video/media review
- [ ] Supported MP4/WebM, unsupported codec/container and malformed file.
- [ ] Zero-duration, oversized and too-long clip.
- [ ] Frame sampling at minimum and maximum supported count.
- [ ] Decode failure, cancellation and timeout.
- [ ] Memory/object URL cleanup.
- [ ] UI never claims deepfake detection if it only samples frames.
- [ ] Exported frame evidence includes source fingerprint and sample metadata.

### 6.7 Cases, reports and authentication
- [ ] Browser-only mode: create/edit/delete/export/import/verify within documented local storage limits.
- [ ] Hosted mode: sign in, sign out, session expiry and authorization.
- [ ] Create/read/update/archive/delete case according to policy.
- [ ] Add/remove notes, evidence and findings.
- [ ] Filter/search/sort/paginate.
- [ ] Export TXT/JSON/PDF.
- [ ] Import backup with valid schema, invalid schema, oversized file and wrong digest.
- [ ] Tampered report snapshot is rejected.
- [ ] Refresh and new tab persistence behavior.
- [ ] Cross-tenant read/write/export/verify attempts are rejected.
- [ ] Empty, loading, backend unavailable and unauthenticated states.
- [ ] No misleading “saved” confirmation before persistence succeeds.

### 6.8 FIRSTLIGHT web UI
- [ ] FIRSTLIGHT route direct load and auth boundary.
- [ ] Workspace selection and role-aware navigation.
- [ ] Cases list, create, detail and filters.
- [ ] Evidence import, digest verification and quarantine states.
- [ ] Timeline sorting, timezone display and unknown timestamps.
- [ ] Findings, confidence, rationale and evidence references.
- [ ] Investigation start, progress, retry, cancellation and completion.
- [ ] Report generation, export and verification.
- [ ] Wazuh integration status: unconfigured, configured, unavailable, stale, healthy and error.
- [ ] Agent allowlist and read-only ingestion status.
- [ ] Response request, approval, execution and independent verification states.
- [ ] Response actions are not shown as available when backend configuration is absent.
- [ ] AI advisory output cannot bypass human approvals.
- [ ] All action buttons have observable result/error states.

### 6.9 Learning / academy / scam challenge
- [ ] Lesson list and all lesson links.
- [ ] Lesson content proofread for correctness and current terminology.
- [ ] Progress save/reset behavior.
- [ ] Quiz every answer option, feedback and retry.
- [ ] Keyboard and screen-reader use.
- [ ] No fabricated statistics or unsupported security claims.

### 6.10 Native endpoint sensor and tools/status
- [ ] Documentation/command examples match the actual sensor CLI.
- [ ] Permission and OS prerequisites are clear.
- [ ] Safe sample logs produce expected output.
- [ ] Malformed/oversized logs fail safely.
- [ ] File-integrity baseline and change detection are reproducible.
- [ ] Status labels distinguish local-only, not configured, unavailable and live verified.
- [ ] No unsupported live telemetry claim is displayed.

---

## 7. Automated test and security quality gates

The repository already has multiple CI workflows. The goal is not to add overlapping CI for its own sake; it is to ensure each critical user journey is tested once at the right layer and that failures are actionable.

### Required gates on every PR
- [ ] Python unit tests and type/static checks used by the project.
- [ ] FIRSTLIGHT API tests.
- [ ] Web typecheck and unit tests.
- [ ] Production build.
- [ ] Browser route smoke and critical user journey tests.
- [ ] Android unit/contract tests and emulator install/launch smoke.
- [ ] Dependency vulnerability audit for every runtime dependency set.
- [ ] Secret scanning across the full git history.
- [ ] CodeQL/SAST.
- [ ] Container build and configuration validation.
- [ ] Migration tests against supported database versions.
- [ ] License and dependency provenance report.
- [ ] Link check for canonical documentation.
- [ ] Test results attached to the exact commit SHA.

### Security review profile

Use these as structured review references, not badges or claims of certification:

- OWASP ASVS 5.0.0 for web application and API controls.
- OWASP MASVS and MASTG for Android client security and test procedures.
- OWASP WSTG for web application testing procedures.
- NIST SP 800-61 Rev. 3 for incident-response lifecycle and governance.
- Wazuh official API documentation for exact supported API behavior and version compatibility.
- Playwright browser automation plus axe-core for repeatable UI and accessibility checks.

A scanner pass is not proof of security. Every applicable control should be marked Pass, Fail, Not Applicable with rationale, or Not Tested, with evidence and exact build/commit context.

### Suggested additional checks (only if not already covered)
- Python: `pip-audit`, Ruff, mypy/pyright where compatible, Bandit as a supplementary signal.
- JavaScript: `npm audit`, ESLint, TypeScript, lockfile integrity.
- Containers: Trivy or Grype, image SBOM, non-root runtime and minimal base image review.
- Secrets: Gitleaks or equivalent full-history scan.
- Web: Playwright, axe-core, Lighthouse as a performance/accessibility signal.
- API: Schemathesis or property-based contract tests where OpenAPI coverage is reliable.
- Android: MobSF as a supplementary static/dynamic signal; manual MASTG tests remain required.
- Supply chain: SBOM (CycloneDX or SPDX), pinned actions/dependencies, provenance and release artifact hashes.

Do not install all tools blindly. Add only those that produce useful, maintained, non-duplicative checks with a documented owner and failure policy.

---

## 8. Open-source references and how to apply them

These projects and standards should inform implementation and acceptance. Reuse patterns and compatible code only after reviewing licences, maintenance state, dependency footprint and threat model.

| Reference | Use in SATARK/FIRSTLIGHT | Guardrail |
|---|---|---|
| OWASP ASVS 5.0.0 | Web/API authentication, authorization, validation, session, file handling, logging and configuration verification | Map applicable controls; do not claim OWASP certification |
| OWASP MASVS / MASTG | Android storage, platform permissions, cryptography, privacy, resilience and device test procedures | Manual device tests remain necessary |
| OWASP WSTG | Web application and API test scenarios | Scope tests to owned/authorized deployment |
| NIST SP 800-61 Rev. 3 | Incident response preparation, detection, response, recovery and governance | Adapt to actual operating model |
| Wazuh API docs | Manager API, agent operations and active-response behavior | Pin exact version; use disposable authorized agents |
| Playwright | Browser route and interaction regression tests | Use real app behavior, not only mocked happy paths |
| axe-core | Automated accessibility checks | Combine with manual keyboard, screen reader and user testing |
| Sigma | Portable detection-rule structure and content conventions | Validate rule semantics and source provenance |
| YARA | Optional local pattern matching and test fixtures | Keep Android/native packaging claims accurate |
| CycloneDX / SPDX | SBOM and dependency/license inventory | Include transitive dependencies and build-time components |

### Research links

- OWASP ASVS: https://github.com/OWASP/ASVS
- OWASP ASVS downloads: https://asvs.owasp.org/downloads/
- OWASP MASTG: https://mas.owasp.org/MASTG/
- OWASP MASVS: https://mas.owasp.org/MASVS/
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- NIST SP 800-61 Rev. 3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- Wazuh API reference: https://documentation.wazuh.com/current/user-manual/api/reference.html
- Playwright accessibility testing: https://playwright.dev/docs/accessibility-testing
- Sigma specification: https://github.com/SigmaHQ/sigma-specification
- YARA documentation: https://yara.readthedocs.io/
- CycloneDX: https://cyclonedx.org/
- SPDX: https://spdx.dev/

---

## 9. Model/data quality and dataset expansion

“Add as much data as possible” must not mean downloading arbitrary malware, scraping unlicensed data, adding unlabelled records or inflating metrics. For a security product, bad data can create dangerous false confidence.

### Data acceptance rules
- Every dataset has a named owner, source URL, acquisition date, licence/terms, version and checksum.
- Store manifests and metadata in Git; do not commit large raw malware corpora or private incident evidence.
- Prefer reproducible download/build steps with pinned immutable source revisions.
- Record label provenance, class balance, missingness, duplicate rate and file-type coverage.
- Separate train, validation and test by source/campaign/time where possible to reduce leakage.
- Keep a clean, untouched holdout set.
- Record precision, recall, specificity, false-positive rate, F1, PR-AUC, ROC-AUC, calibration and abstention/coverage.
- Report confidence intervals and per-file-type/per-source performance where sample size permits.
- Test adversarial and out-of-distribution inputs.
- Keep synthetic fixtures labelled as synthetic and separate from real-world evaluation.
- Never label an unknown/no-match result as benign.
- Never use research corpus labels as a guarantee of safety.
- Verify data reuse rights before redistribution or model training.

### Recommended data additions
1. Curated benign file-format fixtures for supported formats and malformed edge cases.
2. Independently labelled, legally acquired malicious/benign evaluation corpus, stored outside Git if redistribution is restricted.
3. A manifest-only data registry with hashes, licence, source, split and intended use.
4. Sanitized FIRSTLIGHT event bundles covering Windows, Linux, authentication, process, network and file-integrity scenarios.
5. Positive and negative Wazuh lab scenarios, with expected alert IDs and expected non-alert controls.
6. Tenant-isolation fixtures with distinct tenant IDs and roles.
7. Timezone, clock-skew, duplicate, replay and out-of-order timeline fixtures.
8. Evidence corruption, tampering, truncation and export/import fixtures.
9. Android harmless fixture corpus for extension spoofing, malformed headers, oversized inputs and supported structural edge cases.
10. Accessibility fixtures for long labels, text scaling, keyboard focus and reduced motion.

All fixtures must be harmless. Do not add live malware binaries to normal developer test paths or ask testers to run malware on personal devices.

---

## 10. Release gates and definition of done

SATARK may be described as feature-complete for a specific scope only when the relevant gates below are backed by evidence. The overall platform is not complete merely because unit tests pass.

| Gate | Required evidence | Current status from this audit |
|---|---|---|
| Source/build health | Exact-commit CI, clean install/build, reproducible commands | Not re-run in this audit; CI workflows exist |
| Web UI | Browser-driven route and control test evidence | Public page readable; interactive acceptance not performed |
| Production | Smoke against exact deployed SHA, not PR contract only | Workflow exists; current exact-main live smoke not confirmed here |
| FIRSTLIGHT local | Full case lifecycle with durable DB and restart | Not independently executed |
| Tenant isolation | Distinct users/tenants and non-owner DB role | Not independently executed |
| Wazuh telemetry | Real authorized lab ingestion and restart/replay | Not independently executed |
| Wazuh response | Safe lab action plus independent state verification and reversal | Not independently executed |
| Android emulator | Install, launch and core flows on supported emulator | Workflow exists; not run in this audit |
| Physical Android | Sharesheet, SAF, reboot, Doze, OEM and cleanup tests | Not performed |
| Model evaluation | Independently labelled holdout, leakage review and metrics | Existing model cards need artifact-level revalidation |
| Backup/restore | Real PostgreSQL + evidence store recovery drill | Not independently executed |
| Accessibility | Automated and manual keyboard/screen-reader checks | Not independently executed |
| Licensing | Repository, assets, datasets, dependencies and docs reconciled | Not independently resolved in this audit |
| Docs | Canonical index, stale references removed, claims reconciled | Cleanup remains |
| Release artifact | Signed release, SBOM, provenance, hashes and rollback plan | Existing v0.1.0 is debug-signed evaluation artifact |

### Release decision rules

- **PASS:** exact test run, exact commit/build, evidence reference and expected result are recorded.
- **FAIL:** test executed and did not meet acceptance criteria.
- **BLOCKED:** environment, account, physical device or permission is unavailable.
- **NOT TESTED:** no execution evidence exists.
- **NOT APPLICABLE:** reason is documented and approved.

Do not mark BLOCKED or NOT TESTED as PASS. Do not create a release gate input that asks an operator to assert a test passed without requiring an evidence link or artifact.

---

## 11. Immediate execution order

### P0 — Establish trustworthy evidence
1. Capture the current main SHA, latest workflow runs and production deployed SHA.
2. Run the exact-main CI workflows to completion; inspect failed job logs, not only summary badges.
3. Run the live production smoke on the actual production deployment.
4. Open the production site in a real browser and complete the web checklist.
5. Establish a disposable FIRSTLIGHT environment with two tenants and distinct roles.
6. Execute the complete case/evidence/report lifecycle and tenant-isolation tests.
7. Execute Wazuh ingestion in an authorized lab; leave response disabled until the lab is verified.

### P1 — Complete mobile and operational verification
8. Build/install the exact release candidate on a supported emulator.
9. Run the full Android workflow checklist on a physical device.
10. Complete PostgreSQL and evidence-store backup/restore.
11. Re-run model evaluation on a legal, independent holdout set.
12. Complete ASVS/MASVS/WSTG control mapping and fix high-risk findings.

### P2 — Simplify and polish
13. Decide the Streamlit product's supported/deprecated/removed status.
14. Remove stale docs/scripts/workflows only after reference and dependency analysis.
15. Reconcile README, model cards, dataset manifests, release notes and status claims.
16. Finish keyboard, screen-reader, contrast, responsive, reduced-motion and empty/error-state review.
17. Generate SBOM, licence inventory and reproducible release provenance.
18. Publish a release candidate only after all required gates are PASS or explicitly approved exceptions.

---

## 12. Evidence record template

Use one row per test case. Store sanitized artifacts; never commit private evidence, real malware or credentials.

| Field | Required value |
|---|---|
| Test ID | Stable ID, e.g. `FL-TENANT-004` |
| Product area | Web / Android / API / FIRSTLIGHT / Wazuh / Operations |
| Build | Exact commit SHA and artifact digest |
| Environment | OS, device/browser, API/database/Wazuh versions |
| Preconditions | Accounts, roles, feature flags and fixtures |
| Steps | Exact reproducible steps |
| Expected | Explicit expected result |
| Actual | Observed result |
| Status | PASS / FAIL / BLOCKED / NOT TESTED / N/A |
| Evidence | Screenshot, sanitized log, test report or artifact URI |
| Defect | Issue/PR link |
| Tester and date | Responsible tester and timestamp |
| Cleanup | Resources/accounts/data removed or retained under policy |

---

## 13. Final independent conclusion

The repository already contains many of the right building blocks. The largest remaining risk is a gap between **implemented**, **configured**, **deployed**, **tested**, and **independently verified**.

The project should not be called fully complete until:
- the Vercel product is tested interactively, not just fetched;
- FIRSTLIGHT completes a real multi-tenant case lifecycle on its intended self-hosted stack;
- Wazuh ingestion and any response action are verified in an authorized disposable lab;
- Android works on physical devices through real Sharesheet and SAF flows;
- backup/restore, security controls, model limitations and release provenance are evidenced;
- stale documentation and legacy architecture are resolved without deleting required product behavior.

This is a practical completion plan, not a claim that all of these tests have already passed.


## 14. Follow-up evidence captured during this audit (2026-12-06)

After the initial write-up, I queried the exact-main GitHub Actions history and inspected the relevant production smoke logs.

### Exact-main CI and security results

For main commit `7533dd326bf5296e06c7a0d144ef21329823f39c`:
- General CI: **success** — https://github.com/kaustubhdua/Satark/actions/runs/47619907781
- CodeQL: **success** — https://github.com/kaustubhdua/Satark/actions/runs/47619907755
- Security/dependency audit: **success** — https://github.com/kaustubhdua/Satark/actions/runs/47619907788
  - Python dependency audit passed.
  - npm dependency audit passed.
  - Gitleaks full-history secret scan passed.

Web CI and FIRSTLIGHT API CI success runs visible in the same history were attached to the immediately preceding commit `e17f00aa6b69abb8d8fe0970fcbf56d15d2b1ceb`, not the current main SHA at the time of inspection. Do not report those as exact-main passes until they are run for the current SHA.

### Production smoke results

- A production smoke run initially failed because the Vercel alias still served `c4d84868825371c36f7f3030383a30429cdfef81` while main had advanced to `7533dd326bf5296e06c7a0d144ef21329823f39c`. The route checks passed; the final commit-identity check correctly failed.
- A subsequent deployment-status smoke run passed for main commit `7533dd326bf5296e06c7a0d144ef21329823f39c`: https://github.com/kaustubhdua/Satark/actions/runs/47620022763
- The successful smoke verified HTTP 200 and required security headers for `/`, `/investigate`, `/firstlight`, `/reports`, `/learn` and `/login`.
- It verified browser-only mode: `/api/cases`, `/api/findings` and `/api/reports` returned 503 with `no-store`, so the Vercel server does not claim to persist those records.
- It verified `GET /api/analyze` returns 405 with `no-store`, and a harmless synthetic `POST /api/analyze` returns a structured response.
- It verified `/api/version` reports the exact current main commit.
- The authenticated production smoke step **was skipped**. Therefore production smoke does not verify a hosted FIRSTLIGHT API, authenticated case persistence or real tenant isolation.
- The reported rate-limit mode was `shared-upstash`, with `sharedAcrossInstances=true`.

### What this changes

The live deployment is not simply stale: the later exact-SHA smoke passed. The deployment is explicitly operating in **browser-only** mode, which is a valid documented mode for the frontend but does not constitute a production deployment of the hosted FIRSTLIGHT persistence and Wazuh services. Treat these as separate product scopes.

The live homepage, `/investigate` and `/firstlight` pages were also read through a public page fetch. Their server-rendered content was present. This still does not constitute interactive browser acceptance: forms, buttons, client-side state, file uploads, authentication, browser storage and mobile interactions were not clicked or exercised in this audit.
