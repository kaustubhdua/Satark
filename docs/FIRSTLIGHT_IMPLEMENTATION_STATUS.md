# FIRSTLIGHT implementation and acceptance status

**Status: implementation in progress; not commercially accepted.** This document is a short status summary, not proof of a live deployment. The exact tested commit and environment-specific evidence must be recorded in release-gate/EXACT_SHA.md.

## Implemented in the current candidate

- Tenant-scoped cases, evidence, findings, investigation workflows and audit records.
- First-party Linux sensor protocol with per-sensor HMAC authentication, timestamp validation, persistent nonce replay protection and bounded event batches.
- Database-backed sensor enrollment, one-time key delivery, encrypted secret storage, key rotation and revocation.
- Linux authentication-log cursor, bounded process snapshots, outbound TCP/UDP socket metadata and selected-path file-integrity snapshots.
- Local hash-chained event journal (64 MiB cap, anchored compaction), durable upload checkpoint, stable event IDs and DB-enforced idempotency, and scheduled systemd collection/upload units.
- Deterministic native-event triage and evidence-linked findings.
- Guarded native response queue with separate requester/approver/executor roles, signed at-most-once delivery and endpoint receipts.
- One fixed response action: a five-minute nftables block for a globally routable address, disabled by default and protected by explicit network exclusions.

## Explicit limitations

- Linux only. No Windows/macOS endpoint agent, kernel/eBPF telemetry, packet capture, full network-flow collection, remote configuration, tamper protection or vulnerability management.
- Process data is periodic /proc snapshot metadata; short-lived processes can be missed. Command lines and environment variables are intentionally not collected.
- File integrity only covers explicitly selected paths and bounded regular files. Incomplete scans suppress deletion inference.
- Native response currently supports only temporary nftables IP blocking. No account disable, process termination, host isolation or arbitrary command execution.
- Sensor acknowledgement is not independent proof that a firewall rule is active. An operator must inspect endpoint state and separately record verification.

## Acceptance still required

1. Run migrations against the intended PostgreSQL version and prove tenant RLS, sensor enrollment, revocation, key rotation, nonce replay rejection and cross-tenant isolation with two real tenants.
2. Install the sensor on disposable supported Linux distributions. Verify log rotation, /proc permissions, network socket observations, FIM add/modify/missing behavior, resource ceilings and reboot recovery.
3. Prove upload retries, server restarts, duplicate events, event-ID collision rejection, evidence-object cleanup and checkpoint recovery.
4. Run the fixed nftables helper in an isolated disposable endpoint. Verify IPv4/IPv6 blocks, five-minute expiry, protected-network rejection, restart behavior and manual recovery.
5. Perform independent endpoint-side verification and record evidence IDs, timestamps, exact commit SHA and reviewer sign-off.
6. Verify production backups and an isolated restore, secrets rotation, HTTPS, monitoring and release rollback.

## Product separation

FIRSTLIGHT acceptance is independent of Android File Guard acceptance. FIRSTLIGHT evidence cannot certify Android file scanning, and Android build/test evidence cannot certify FIRSTLIGHT hosted persistence, endpoint collection or response.

Do not market FIRSTLIGHT as full EDR or a production-ready endpoint response platform until the applicable acceptance gates are complete.