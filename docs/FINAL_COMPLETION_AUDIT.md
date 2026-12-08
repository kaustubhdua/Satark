# SATARK completion audit

**Audit scope:** current-main reconciliation and first-party FIRSTLIGHT integration  
**Working branch:** `codex/satark-mainline-integration`  
**Baseline main:** `c667c73bd280d9f4b8605824cc7957ef81c04164`  
**Audit status:** IN PROGRESS — not a release certification.

## Summary

The repository has two independently accepted products: offline Android File Guard and FIRSTLIGHT. The current work is an integration candidate built from current `main`, not a production release. Existing PRs and working branches were preserved. The integration branch began from current main and ported non-conflicting native FIRSTLIGHT files, then reconciled the backend, response API, Docker images, Compose configuration, workflows and web workspace.

The candidate removes active Wazuh imports/routes from the backend and response API, removes the Wazuh worker image and local Compose service, and removes orphaned Wazuh worker/stand-in scripts. Historical migration references may remain where needed for provenance. A final repository-wide scan is still required before claiming the active runtime is Wazuh-free.

## Implemented in the candidate branch

- Native sensor enrollment, encrypted credential storage, HMAC-SHA256 ingestion, timestamp/nonce replay protection and server-side tenant/case binding.
- Database event registry with unique `(sensor_id,event_id)` idempotency constraint.
- Native Linux authentication-log, bounded process, TCP/UDP socket and selected-path FIM collection.
- Bounded local journal, checkpoint-after-ack upload and spool/recovery tests.
- Native response approval API and command queue.
- Sensor keyring support with active-key-first MultiFernet encryption and a dry-run/apply re-encryption utility.
- No-store headers for one-time enrollment and key-rotation responses.
- Separate unprivileged response agent and root-owned firewall helper service. Only the helper service receives CAP_NET_ADMIN; local response is disabled by default.
- Mainline web page reconciled to remove Wazuh preview while retaining the current investigation UX; native sensor enrollment panel added to persistent case workspace.
- Mainline README and capability registry updated for native Linux telemetry and its actual limitations.
- CI workflows updated to include native tests and restore an exact-SHA release gate.

## Known failures and outstanding verification

- The candidate has not yet completed its final exact-SHA CI/API/Web run. Earlier candidate runs exposed stale test references and PostgreSQL role assertion issues; fixes were committed, but their final results must be checked on the current SHA.
- The response helper/systemd boundary has not been executed on a disposable Linux host with real nftables. Use `scripts/accept_native_response_host.sh`.
- PostgreSQL clean upgrade, prior-schema upgrade, RLS and concurrent idempotency must pass on the integration branch's exact SHA.
- S3/object-store failure reconciliation and off-host isolated restore are not externally accepted.
- Hosted login/MFA and worker restart recovery require hosted environment acceptance.
- File Guard source/privacy, model/dataset provenance, release signing, emulator and physical-device acceptance remain separate and incomplete.
- The response ledger is local SQLite and supports only a single durable API host; do not horizontally scale it.
- The Linux sensor is user-space and limited; it is not kernel-level EDR and does not capture packet payloads, full process arguments/environments, DNS history or all filesystem activity.
- File Guard is a triage tool, not certified antivirus software.

## Separate release decisions

- **File Guard:** NOT ACCEPTED pending independent Android build, privacy, dataset, signing and physical-device evidence.
- **FIRSTLIGHT:** NOT ACCEPTED pending exact-SHA automated gates and external Linux/PostgreSQL/object-store/worker/auth/backup acceptance.

See [ARCHITECTURE.md](ARCHITECTURE.md), [THREAT_MODEL.md](THREAT_MODEL.md), [NATIVE_ENDPOINT_SENSOR.md](NATIVE_ENDPOINT_SENSOR.md) and [RELEASE_ACCEPTANCE_MATRIX.md](RELEASE_ACCEPTANCE_MATRIX.md).
