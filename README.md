# SATARK

Privacy-first scam and incident analysis with an arcade-style interface. SATARK checks messages, links, QR codes, PDFs, images, video frames and files **in your browser** (nothing you check is uploaded; the one optional exception is the "Open and inspect the page" button, which asks SATARK's server to visit a link for you), and ships **FIRSTLIGHT**, an evidence-first incident workspace that can optionally run against your own server with SATARK's first-party Linux sensor.

## Project ownership

SATARK is owned and maintained by Kaustubh Dua (`@kaustubhdua`). Commit history on `main` is attributed to this account; third-party code, dataset and licence attribution is kept in [`NOTICE.md`](NOTICE.md).

<p>
  <img src="assets/screens/home.png" alt="SATARK home" width="49%">
  <img src="assets/screens/file-guard.png" alt="File Guard" width="49%">
  <img src="assets/screens/url.png" alt="URL check" width="49%">
  <img src="assets/screens/challenge.png" alt="Scam Challenge" width="49%">
</p>

## What it does

| Area | What you get | Where it runs |
| --- | --- | --- |
| Link, message, QR checks | Explainable rule signals plus two small trained advisory models | Browser |
| File Guard | Magic-byte and extension mismatch, script and macro indicators, PE/ELF/DEX/APK structure, archive listing, entropy, embedded links, SHA-256; files hidden inside images and videos (polyglots, data after the picture, SVG scripts, decompression bombs); malicious Python pickle and ML model files (`.pkl`, `.pt`, `.joblib`, `.npy`) read without loading them | Browser (web) and Android |
| Link survey (optional) | On request, SATARK's server opens a link (public addresses only, no scripts, no cookies, nothing returned but the analysis) and reports redirects, certificate, password/OTP/card fields, forms posting elsewhere and brand pretence. Switch off with `SATARK_LINK_SURVEY=off` | Server |
| Evidence assistant | Ask questions about messages, statements and logs you add, and draft a report in which every line quotes its source. Item-by-item human approval, a content hash that voids approval if the report changes, masked exports, and a self-check. No outside AI service | Browser |
| PDF, image, video review | Text extraction with optional OCR, metadata, hashes, sampled frames | Browser |
| FIRSTLIGHT | Cases, evidence with SHA-256, findings, timeline, hash-chained audit trail, sealed reports (PDF/TXT/JSON) | Browser, or hosted API |
| Native Linux sensor | Configured authentication logs, bounded process/socket snapshots and selected-path file-integrity observations | Hosted API + enrolled Linux endpoint |
| Guarded response | Disabled by default; four-eyes approval and independent verification | Hosted API |
| Academy | Lessons and a 100-level Scam Challenge | Browser |

Nothing is uploaded in browser-only mode. Trained models never produce a verdict; they are one signal among others.

## Architecture

```
web/            Next.js app: all analysis, UI, browser workspace (IndexedDB), proxy to the API
firstlight_api.py, satark_backend.py     FastAPI service: accounts, tenants, cases, evidence, reports
firstlight_investigation_worker.py       Durable investigation jobs
firstlight_native_api.py, firstlight_native_agent.py, satark_native_sensor.py   First-party signed Linux sensor path
evidence_store.py                        Filesystem or S3-compatible evidence objects
file_guard/     Python file inspection engine (also bundled into the Android app)
android/        Android app (Jetpack Compose + Kotlin + Chaquopy) for offline file scanning
ml/             Training scripts and model JSON; web/src/lib/models holds the same files
integrations/   First-party fixed-schema native response helper
migrations/     Alembic schema
```

Stack: TypeScript/Next.js, Python 3.13/FastAPI/SQLAlchemy, PostgreSQL or SQLite, optional S3, Kotlin/Gradle, optional local Ollama (advisory only).

## Run it

**Web only (browser-only mode, no backend):**

```
cd web && npm ci && npm run dev      # http://localhost:3000
```

**Full stack (API, worker, database):**

```
cp .env.example .env                 # fill in real secrets; never commit .env
docker compose -f docker-compose.local.yml up --build
```

or without Docker:

```
pip install -r firstlight-api-requirements.txt
uvicorn firstlight_api:app --port 8788
SATARK_API_INTERNAL_URL=http://localhost:8788 npm --prefix web run dev
```

Use `localhost`, not `127.0.0.1`, in the browser; the API checks the request origin.

**Android debug build:** `gradle -p android :app:assembleDebug` (needs the Android SDK and JDK 17). CI builds the app and runs it on an emulator.

## Configuration

Everything is environment variables; `.env.example` and `deploy/production.env.example` list them with comments. The ones that matter:

- `SATARK_DATABASE_URL` — SQLite by default, PostgreSQL for production.
- `SATARK_EVIDENCE_BACKEND` = `filesystem` or `s3`, with `SATARK_S3_BUCKET`, `SATARK_S3_ENDPOINT_URL`, `SATARK_S3_SSE` (S3 needs `requirements-s3.txt`).
- `SATARK_SMTP_*` — password reset, invitations and e-mail verification.
- `SATARK_REQUIRE_MFA`, `SATARK_MFA_ENCRYPTION_KEY` — TOTP MFA.
- `FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS` — comma-separated Fernet keyring; active key first, retained previous keys after it. The legacy singular key is supported for migration.
- Optional local AI: `scripts/setup-ollama.sh` (or `.ps1`) installs Ollama after asking, then pulls a small model (default `qwen2.5:3b`). It is advisory only, and SATARK's deterministic analysis still works without it. A browser or server hosted on Vercel cannot reach an Ollama running on your own computer, so use it only when SATARK runs on the same machine or private network.
- `SATARK_ENABLE_LIVE_RESPONSE` and `FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS` — native Linux response remains disabled by default and requires reviewed protected-network exclusions.

## Tests

```
python -m pytest tests                       # Python
cd web && npm test                           # unit and contract tests
cd web && npm run test:browser               # Playwright + axe at three viewports (needs Chromium)
cd web && npm run test:browser:live          # live Vercel route + interaction acceptance after deployment
cd web && SATARK_WEB_URL=http://localhost:3100 node tests/hosted-journey.mjs   # hosted mode: web + API (env options in the file header)
cd web && npm run typecheck && npm run build
```

Local protocol checks (these use stand-ins, see the table below):

```
pip install "moto[server]" aiosmtpd boto3
python scripts/check_s3_smtp_local.py
```

## Models

Small binary-token logistic regressions, JSON weights, identical in `ml/models` and `web/src/lib/models`, scored by Python and JavaScript within 1e-9 (enforced by tests). Held-out metrics from the model files themselves:

| Model | ROC-AUC | Recall at "high" | False-positive rate at "high" | Training data |
| --- | --- | --- | --- | --- |
| URL host | 0.949 | 0.78 | 0.9% | Phishing.Database (MIT) vs. popular domains |
| SMS / short message | 0.994 | 0.82 | 0.1% | SMS Spam Collection + short phishing e-mails |
| E-mail | 0.998 | 0.97 | 0.9% | Enron + Nazario + phishing corpora |
| PDF structure | 0.995 | 0.96 | 3.3% | CIC-Evasive-PDFMal2022 |
| Image (experimental) | 0.866 | 0.45 | 5.3% | 300 AI-vs-real images |

Additional check: 6,000 Enron-Spam messages that were not used in training scored ROC-AUC 0.9975 with the shipped message/e-mail model. Enron is 2005 bulk spam, so this shows cross-corpus generalisation, not coverage of current campaigns. Details and retraining steps: [`ml/README.md`](ml/README.md).

## Security design

- Browser-only mode keeps files, cases and reports in the browser; the Content-Security-Policy, origin checks and rate limits are covered by tests.
- Hosted mode: Argon2 password hashing, optional TOTP MFA, per-tenant row scoping, role checks on every route (see `tests/test_authorization_matrix.py`), request size limits, and tests for upload and cross-tenant access.
- Evidence is stored with a SHA-256 digest and re-checked on read. Audit events are hash-chained. This detects accidental or casual modification; it is **not** tamper-proof, because anyone who controls the database and the evidence store can rewrite both.
- SATARK is a triage aid, not antivirus. File Guard's verdicts are advisory and rest on structural and lexical signals; the evaluation evidence does not support a claim of malware protection. Detection rule metrics (`docs/DETECTION_EVALUATION.md`) come from author-labelled scenarios, not independent or real-world data.
- FIRSTLIGHT uses first-party Linux telemetry and a signed ingestion protocol. Its current scope is limited; it is not kernel-level EDR, does not capture packet payloads or full filesystem activity, and does not support Windows/macOS sensors. Native response is disabled by default and limited to a fixed five-minute nftables IP block; an endpoint acknowledgement is not independent proof of containment.
- Report vulnerabilities as described in [`SECURITY.md`](SECURITY.md).

## What has and has not been verified

| Item | Status |
| --- | --- |
| Web app, FIRSTLIGHT engine, models, File Guard | Tested in CI and locally |
| Hosted API and worker on PostgreSQL 16 | Tested (migrations, tenant isolation, full browser journey) |
| S3 evidence store | Protocol-tested against moto (a local S3 server). Not tested against AWS |
| SMTP mail | Protocol-tested against a local SMTP server (STARTTLS and implicit TLS). Not tested against a hosted provider |
| Native sensor | Unit and protocol tests exist; disposable Linux enrollment, telemetry and recovery acceptance remains outstanding |
| Native response | Unit tests exist; real systemd/nftables acceptance remains outstanding |
| Android app | Built and run on an emulator in GitHub CI. Not tested on a physical phone |
| Docker Compose stack | Compose files validated in CI; the full stack was not started in this repository's development sandbox |

## Known limitations

- The four shipped learned models are weak, advisory signals for hostname text, short messages, email wording and PDF structure. URL and SMS models were retrained from UCI-only CC BY 4.0 sources; no learned image-authenticity model is shipped because its former source provenance and licence could not be verified. Local image metadata, ELA measurements, QR decoding and SHA-256 remain available.
- File Guard is static inspection: no sandbox execution and no cloud reputation lookups. On Android, periodic rescans use WorkManager (15-minute minimum, not an exact timer), so there is no second-by-second, always-on monitoring.
- Browser-only data is lost if site data is cleared; use the backup export.
- Reputation feeds (VirusTotal and similar) are deliberately not included.

## Contributing

Open an issue or pull request. Run the Python and web tests above first and keep new copy honest: no placeholder text, no claims the code does not back.

## Licence

AGPL-3.0, see [`LICENSE`](LICENSE). Third-party notices and dataset licences are in [`NOTICE.md`](NOTICE.md).


## Documentation and acceptance

- [Architecture and data flows](docs/ARCHITECTURE.md)
- [Threat model and residual risks](docs/THREAT_MODEL.md)
- [FIRSTLIGHT native Linux sensor guide](docs/NATIVE_ENDPOINT_SENSOR.md)
- [FIRSTLIGHT and File Guard release acceptance matrix](docs/RELEASE_ACCEPTANCE_MATRIX.md)
- [SATARK File Guard Android acceptance runbook](docs/FILE_GUARD_ACCEPTANCE.md)
- [Final repository completion audit](docs/FINAL_COMPLETION_AUDIT.md)
- [Authoritative engineering backlog](docs/ENGINEERING_BACKLOG.md)

File Guard and FIRSTLIGHT have separate release decisions. CI results do not replace physical Android-device, disposable Linux endpoint, hosted identity, real object-store or off-host recovery acceptance.
