# FIRSTLIGHT

FIRSTLIGHT is SATARK's evidence-first incident investigation workspace and first-party Linux telemetry service. It is separate from Android File Guard: FIRSTLIGHT is a hosted/self-hosted investigation product, while File Guard scans explicitly selected or shared files locally on Android.

## Operator workflow

1. Create or open a tenant-scoped case.
2. Import permitted JSON/CSV evidence or enroll a Linux endpoint from the case's First-party Linux sensors panel.
3. Install the SATARK native sensor on that endpoint. The sensor collects configured authentication-log observations, bounded process snapshots, active TCP/UDP socket metadata and selected file-integrity metadata.
4. The sensor appends observations to a local hash-chained journal and uploads bounded, HMAC-authenticated batches over HTTPS.
5. FIRSTLIGHT validates the enrolled sensor, tenant/case binding, nonce, event schema and source digest before persisting evidence.
6. Run the deterministic investigation engine, review evidence-linked findings and gaps, and record human decisions.
7. A separately approved operator may queue the one currently supported native response action: a temporary public-IP block on an enrolled Linux endpoint. The action is disabled by default and must be independently verified on the endpoint.

## Architecture

- Web workspace: Next.js case, evidence, finding, audit and response review UI.
- API and persistence: SATARK FastAPI, SQLAlchemy, PostgreSQL in production or SQLite for local development.
- Native Linux sensor: first-party Python collector and uploader; no Wazuh agent, Manager, Indexer, SDK or service is required.
- Evidence and investigation: private evidence storage, SHA-256 verification, deterministic rules, timeline reconstruction and durable investigation jobs.
- Response: a signed, at-most-once command queue and fixed endpoint helper. No arbitrary shell execution and no AI-triggered response.

## Native endpoint scope and limitations

Current Linux collection is polling-based:
- Authentication observations from one explicitly configured Linux auth log.
- Bounded /proc process snapshots. Short-lived processes between scans can be missed; command lines and environment variables are not collected.
- Active TCP/UDP socket metadata from /proc/net. This is not packet capture, DNS monitoring or full network-flow telemetry.
- Hash and metadata observations for explicitly selected paths. Incomplete scans suppress deletion inference.

The current sensor is not full EDR. It does not provide kernel/eBPF monitoring, tamper-resistant self-protection, Windows/macOS agents, remote configuration management, vulnerability management, complete network telemetry or automatic containment.

The only native response action currently implemented is a five-minute nftables block for a globally routable IPv4/IPv6 address on an enrolled Linux endpoint. Account disabling, process killing, host isolation and arbitrary command execution are not supported. Response remains disabled until the operator explicitly configures protected management-network CIDRs and completes the isolated endpoint acceptance tests.

## Required configuration

- FIRSTLIGHT_SENSOR_ENCRYPTION_KEY: stable Fernet key used to encrypt enrolled sensor secrets at rest. Generate once, store in the deployment secret manager and use the same key on every API instance. Losing it makes enrolled sensor keys unreadable.
- FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS: comma-separated CIDRs covering management, API, VPN and critical infrastructure networks. Required before native response can be enabled.
- SATARK_ENABLE_LIVE_RESPONSE=false: default. Change only after a disposable Linux endpoint has passed the response acceptance steps.

Never commit sensor keys, encryption keys, session tokens, database credentials or evidence.

## Acceptance boundary

A green CI run proves code-level checks only. It does not prove hosted persistence, multi-tenant isolation in the target deployment, Linux endpoint coverage, nftables behavior, key rotation, backups or response reversal. See [Native endpoint sensor](NATIVE_ENDPOINT_SENSOR.md), [Production deployment](PRODUCTION_DEPLOYMENT.md) and [Exact-SHA release gate](../release-gate/EXACT_SHA.md).

File Guard and FIRSTLIGHT require separate acceptance evidence. Passing FIRSTLIGHT tests does not certify Android scanning, and Android CI does not certify hosted FIRSTLIGHT.