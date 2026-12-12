# SATARK threat model

## Scope and assets

Assets include user-selected files and local scan reports; account credentials and MFA factors; tenant, case and membership records; original evidence objects and their digests; sensor credentials; event and nonce registries; investigation jobs and findings; response approvals and receipts; database backups and encryption keys.

Security objectives are confidentiality between tenants, integrity and provenance of evidence, authenticated sensor ingestion, bounded endpoint response, offline privacy for File Guard, and recoverable hosted persistence.

## Actors

- Browser user, workspace owner, analyst, responder, approver, executor and verifier.
- Untrusted browser input, uploaded evidence and external URLs.
- Enrolled Linux sensor account and potentially compromised endpoint.
- SATARK API, worker, PostgreSQL runtime/worker/backup roles and object store.
- Root-owned endpoint firewall helper and local operator.

## Trust boundaries and principal threats

| Boundary / asset | Threat | Mitigation in code | Residual risk / acceptance |
|---|---|---|---|
| Android file input | Malformed or oversized file exploits parser or exhausts memory | User-selected files, bounded inspection paths, offline processing | Fuzzing, large-file and physical-device tests still required |
| Browser to API | Session theft, CSRF, cross-tenant access | Authenticated proxy, session handling, server-side membership checks | Hosted login/MFA and production browser acceptance remain external gates |
| API to PostgreSQL | Runtime superuser or BYPASSRLS bypasses tenant policies | Dedicated runtime role, role-hardening script, RLS and readiness assertions | Must pass exact-SHA PostgreSQL integration and production-role checks |
| API to object store | Path traversal, object substitution, partial writes or orphan objects | Server-generated keys, digest verification, bounded content types and reconciliation tooling | S3 fake-client reconciliation tests run in CI; real bucket fault injection and production bucket acceptance remain required |
| Sensor to API | Forged telemetry, replay, oversized batches, cross-tenant writes | HMAC-SHA256, timestamp, nonce registry, strict schema and server-side tenant/case mapping | Compromised sensor key can forge telemetry for that sensor; revoke/rotate promptly |
| Local sensor journal | Local tampering, truncation, disk exhaustion, crash during checkpoint | Hash-chain journal, bounded spool, atomic state writes and checkpoint-after-ack | A root-compromised endpoint can rewrite collector and journal; hash chain is not tamper-proof |
| Investigation worker | Duplicate delivery, lease loss, cross-tenant job reads | Durable job rows, leases/retries, dedicated worker DB role and tenant policies | Multi-replica restart and dead-letter acceptance still required |
| Response API | Self-approval, replay, wrong sensor or case target | Four-eyes workflow, exact sensor/case binding, signed commands, expiry and nonce | Lost acknowledgement remains an explicit unknown state requiring reconciliation |
| Endpoint privileged helper | Agent compromise escalates to arbitrary root commands or firewall edits | Separate service with only CAP_NET_ADMIN; AF_UNIX peer UID; fixed schema/action/TTL; protected CIDRs; root-owned local disable switch; dedicated nftables table validation | Compromised sensor UID can still request public-IP blocks when response is enabled; real disposable-host/systemd/nftables test required |
| Operator workflow | Detection treated as verdict or sensor receipt treated as containment | Evidence-linked findings, uncertainty language and independent operator verification | Human error and incomplete source coverage remain |
| Backups and encryption keys | Loss or theft prevents recovery or exposes stored credentials | Separate backup credentials, keyring rotation utility and off-host backup configuration | Production off-host backup and isolated restore not yet independently accepted |

## Abuse cases and controls

### Tenant escape
Every sensor event derives tenant, case and actor from the enrolled sensor record. Client-supplied tenant/case fields do not establish ownership. PostgreSQL RLS is required in production and the API refuses unsafe runtime roles. Negative tests must use multiple tenants and the actual non-superuser runtime role.

RLS residual: the API sets actor context transaction-locally through a custom PostgreSQL setting while using a shared, non-superuser runtime login. The runtime role has no SUPERUSER or BYPASSRLS privilege, and RLS protects against omitted tenant filters and ordinary query mistakes. A fully compromised API process that holds the runtime credential can still set another actor context; RLS is not a boundary against complete API-process compromise. Parameterized queries, API authorization, least privilege and process isolation remain required.

### Sensor replay and identity collision
The protocol authenticates timestamp, nonce and exact body bytes. Event identity includes sensor identity and source-specific cursor/observation identity. A unique database constraint on `(sensor_id, event_id)` is authoritative; concurrent duplicate requests must not create duplicate evidence.

### Evidence integrity
The stored digest detects byte changes relative to the recorded digest. It does not independently prove that a source was authentic, that the endpoint was uncompromised, or that a local collector did not falsify an observation.

### Privileged response
The agent cannot invoke a shell or arbitrary nftables expression. The helper accepts only a fixed five-minute block action for a public IP outside root-owned protected CIDRs. It records a durable command ID before execution; an interrupted `started` receipt becomes `unknown` and is never automatically re-executed. The helper reads back its dedicated table and verifies the expiring set entry. A separate operator script, `scripts/verify_native_response_host.sh`, provides independent endpoint verification.

## Operational requirements

- Keep sensor encryption keys in a secret manager. During rotation, retain old keys until all stored credentials are re-encrypted and a protected backup is verified.
- Revoke compromised sensors and rotate their credentials.
- Keep API, worker, migration and backup credentials separate.
- Do not enable endpoint response until a disposable Linux host passes the supplied host acceptance script.
- Do not claim full EDR/SIEM coverage or certified antivirus detection.
- Perform off-host backup and isolated restore drills before production release.

## Residual risk

The current Linux sensor has limited user-space telemetry. It is not tamper-resistant against endpoint root. Native response is a narrow firewall action, not host isolation. The response ledger is single-host SQLite. File Guard dataset provenance, model performance and physical-device acceptance require separate evidence. These residual risks are reflected in [RELEASE_ACCEPTANCE_MATRIX.md](RELEASE_ACCEPTANCE_MATRIX.md).
