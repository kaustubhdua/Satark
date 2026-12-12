# SATARK architecture

## Product boundaries

SATARK contains two independently accepted products.

- **File Guard** is an Android-first, offline file-inspection application. It inspects only user-selected files and stores scan history and reports locally. It is a triage tool, not a certified antivirus product.
- **FIRSTLIGHT** is a first-party, evidence-first incident investigation workspace with a limited Linux sensor and a guarded response path. It is not full EDR/SIEM parity.

The browser application can run in browser-only mode or connect to a self-hosted API. Browser-only data is local to that browser profile and is not shared with the hosted backend.

## Runtime topology

```text
Android File Guard
  SAF / file picker / Sharesheet
       |
       v
  Kotlin / Jetpack Compose
       |
       v
  local Python inspection bridge
       |
       +--> local signatures / bounded parsers / SHA-256
       +--> local SQLite history and reports
       +--> no required network service

Browser (Next.js)
  |-- browser-only workspace and local deterministic + advisory learned analysis
  |-- authenticated same-origin API proxy
  v
SATARK FastAPI
  |-- authentication, MFA, tenant and case authorization
  |-- FIRSTLIGHT native enrollment and HMAC ingestion
  |-- evidence metadata, findings, reports and audit ledger
  |-- response approvals and command queue
  |
  +--> PostgreSQL (production schema, RLS, least-privilege roles)
  +--> filesystem or configured S3-compatible evidence objects
  +--> durable investigation worker
  +--> local response ledger (single-host limitation)

Linux endpoint
  |-- unprivileged collector / journal / uploader / command poller
  |-- HTTPS + HMAC-SHA256 + timestamp + nonce
  |-- signed command response and durable local receipt
  v
FIRSTLIGHT API

Linux response boundary
  unprivileged sensor agent
       | fixed JSON over AF_UNIX
       v
  root-owned firewall helper daemon
       | CAP_NET_ADMIN only in this service
       +--> root-owned enable switch and protected CIDRs
       +--> dedicated nftables table, fixed IP block, 300s expiry
       +--> independent nftables state verification
```

## Native sensor protocol

Enrollment binds a sensor to a server-generated sensor ID, tenant, case and actor. The one-time sensor secret is encrypted at rest using a Fernet keyring. Ingestion authenticates exact request bytes with HMAC-SHA256 and rejects stale timestamps, nonce replay, invalid schemas and oversized batches. Tenant and case scope are resolved server-side; clients cannot choose evidence ownership.

A database registry enforces uniqueness on `(sensor_id, event_id)`. Evidence metadata and content hashes are persisted separately from the event registry. The event registry is the authority for duplicate detection under concurrent submissions.

The collector currently supports configured authentication logs, bounded process snapshots, active TCP/UDP socket metadata and selected-path file-integrity observations. It does not collect kernel events, packet payloads, full process command lines/environments, DNS history, all filesystem activity or complete vulnerability inventory.

## Response boundary

The only implemented response action is a temporary five-minute nftables block for a globally routable IP address. It is disabled by default at both the API and endpoint. The agent has an empty capability bounding set. Only the separate root-owned helper service receives `CAP_NET_ADMIN`; it accepts a fixed JSON schema over a UNIX socket and checks the peer UID, local enable switch, protected networks, command ID and receipt state. It validates the dedicated nftables table before changing it and independently checks the expiring set element afterward.

A sensor acknowledgement is not proof of containment. A separate operator must inspect endpoint state and record verification. The response ledger is local SQLite and requires a single durable API host; it is not a distributed queue.

## Persistence and recovery

PostgreSQL is the production database. Migration credentials, API runtime credentials, worker credentials and backup credentials are separate. Tenant tables use RLS; runtime readiness checks reject superuser/BYPASSRLS or administrative memberships. The worker uses a dedicated database login rather than a caller-settable custom GUC.

Evidence storage supports local filesystem and optional S3-compatible configuration. Database/object-store consistency and off-host restore still require deployment-specific acceptance. The CI backup/restore drill is not proof that a production off-host repository is configured or recoverable.

## Trust boundaries

1. Browser to API: authenticated same-origin proxy, session and tenant authorization.
2. API to PostgreSQL: least-privilege runtime role and RLS; migrations use separate credentials.
3. API to evidence store: server-generated object keys, digest verification and tenant/case binding.
4. Sensor to API: HTTPS-only HMAC protocol, timestamp and nonce replay controls, strict size/schema limits.
5. Sensor process to privileged endpoint helper: UNIX socket peer-credential check and fixed action schema.
6. Operator to response: requester, approver and executor separation, explicit confirmation, expiry and separate verification.

See [THREAT_MODEL.md](THREAT_MODEL.md), [NATIVE_ENDPOINT_SENSOR.md](NATIVE_ENDPOINT_SENSOR.md) and [RELEASE_ACCEPTANCE_MATRIX.md](RELEASE_ACCEPTANCE_MATRIX.md).

## Detection registry and compatibility boundary

The deterministic registry is version 1.1.0 and contains the existing investigation rules plus four first-party native-sensor rules: failed-authentication burst, successful authentication after a burst, public-destination/common-port observation, and script-capable process execution from temporary directories. Each rule has a stable ID, review date, severity/confidence semantics, evidence references, false-positive notes and limitations. Findings remain triage leads, not verdicts; no precision/recall claim is made without an independently labelled holdout corpus.

The active runtime, dependency manifests, deployment configuration, workers, routes and UI do not depend on Wazuh. A narrow deterministic parser remains allowlisted only to interpret historical imported source-severity records; it has no API client, indexer, worker, package, service, environment variable or deployment role. The automated first-party runtime guard enforces this boundary.
