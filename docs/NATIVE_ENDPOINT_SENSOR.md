# FIRSTLIGHT native Linux sensor

FIRSTLIGHT now uses a SATARK-owned Linux sensor, enrollment registry, signed ingestion API and narrowly scoped response agent. The endpoint path is independently implemented and has no external endpoint-platform runtime dependency.

**Product boundary:** FIRSTLIGHT is an evidence-first investigation workspace with limited Linux telemetry. It is not a full EDR/SIEM replacement and must not be marketed as kernel-level monitoring or universal endpoint visibility.

## Architecture

1. **Collection:** `satark_native_sensor.py` reads a configured Linux authentication log, captures bounded `/proc` process snapshots, records active TCP/UDP socket metadata from `/proc/net`, and scans explicitly selected file paths. File-integrity collection stores metadata and SHA-256 hashes, not file contents.
2. **Local journal:** observations are appended to a private JSONL journal with a SHA-256 hash chain. The journal buffers events while offline.
3. **Enrollment and keys:** an authenticated workspace owner or analyst enrolls a sensor against one tenant and case. FIRSTLIGHT generates a UUID and a random 256-bit key, returns the key once, and stores only a Fernet-encrypted key plus its fingerprint. `FIRSTLIGHT_SENSOR_ENCRYPTION_KEY` must be a stable Fernet key shared by all API replicas.
4. **Authentication:** `firstlight_native_agent.py` signs exact request bytes with HMAC-SHA256, a timestamp and a random nonce. The API rejects HTTP, redirects, stale timestamps, reused nonces, malformed batches and oversized bodies.
5. **Authorization and persistence:** the API maps the sensor ID to its server-side tenant, case and actor. Clients cannot choose their persistence scope. Membership and case access are rechecked; source events are stored as private evidence objects and audited.
6. **Investigation:** FIRSTLIGHT's deterministic investigation engine evaluates persisted events. Sensor observations are evidence, not an automatic verdict.
7. **Response:** a separately approved operator may queue one fixed five-minute nftables IP block for a specific enrolled Linux sensor. The unprivileged agent validates the signed command and records an at-most-once receipt, then asks a separate privileged helper over a root-owned Unix socket to apply the block. The helper checks the caller uid, a fixed JSON schema, its own root-owned protected-network file and the existing nftables state, and the agent reads the rule back before reporting success. No arbitrary command or shell text is accepted.

## Enroll a sensor

Set `FIRSTLIGHT_SENSOR_ENCRYPTION_KEY` on every API instance. Generate it once:

```bash
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

Keep the key in a secret manager and preserve it separately from database backups. Losing it makes existing enrolled sensor keys unreadable.

An authenticated owner or analyst enrolls the endpoint against a case:

```bash
curl --fail-with-body --request POST \
  --header "Authorization: Bearer $SATARK_SESSION_TOKEN" \
  --header "Content-Type: application/json" \
  --data '{"tenant_id":"TENANT_UUID","case_id":"CASE_UUID","name":"Linux lab endpoint"}' \
  https://YOUR_FIRSTLIGHT_HOST/api/firstlight/native-sensors/enrollments
```

The API returns a sensor UUID and a 64-character hex key once. Store the key in `/etc/satark-firstlight/sensor.key` with owner `root:root` and mode `0600`. Never place it in shell history, logs, tickets or source control. List, rotate and revoke sensors through the authenticated `/api/firstlight/native-sensors/enrollments` endpoints.

## Install on Linux

Use an authorized disposable Linux host first. From a checked-out release commit:

```bash
sudo scripts/install_firstlight_native_sensor.sh "$PWD"
```

The installer creates the unprivileged `satark-sensor` account, private state directory, systemd collection/upload/response units, a Python virtual environment, a root-owned response helper, and a socket-activated helper unit. The collector, uploader and response agent all run as `satark-sensor` with an empty capability set. Only the helper (`satark-firstlight-response-helper@.service`, started per connection by `satark-firstlight-response-helper.socket`) runs as root, with its capability bounding set reduced to `CAP_NET_ADMIN`, `NoNewPrivileges`, a read-only filesystem and only `AF_UNIX`/`AF_NETLINK` sockets. The socket is mode 0600 owned by `satark-sensor`, and the helper also checks `SO_PEERCRED`.

Configure `/etc/satark-firstlight/agent.env` with the HTTPS events URL and enrolled sensor UUID. Install the one-time key at `/etc/satark-firstlight/sensor.key` (root-owned, mode `0600`).

Configure endpoint-side exclusions in `/etc/satark-firstlight/protected-networks.txt`. It must be a root-owned regular file with mode `0600`, containing every management, API, VPN, bastion and critical infrastructure CIDR, one per line. Empty, missing, invalid, symlinked or broadly readable files make the response helper fail closed. The endpoint exclusions must be at least as broad as `FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS` on the API.

```text
10.20.0.0/16
198.51.100.16/28
2001:db8:1234::/48
```

Replace the documentation-only example ranges above with the actual protected ranges for the environment. Do not enable response until the exclusions have been reviewed.

After configuration:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now satark-firstlight-collect.timer satark-firstlight-upload.timer
systemctl list-timers 'satark-firstlight-*'
journalctl -u satark-firstlight-collect.service -u satark-firstlight-upload.service
```

Enable response only after the disposable endpoint acceptance run passes: `sudo systemctl enable --now satark-firstlight-response-helper.socket satark-firstlight-response.timer`. The timer polls every 30 seconds.

## Collection scope and limitations

- Authentication: incremental reads from one explicitly configured auth log. Some distributions use `/var/log/secure` rather than `/var/log/auth.log`.
- Processes: periodic `/proc` snapshots containing PID, PPID, process name, executable path, UID and start ticks. Short-lived processes between polls can be missed. Command-line arguments and environment variables are deliberately not collected.
- Network: active TCP/UDP socket metadata from `/proc/net`, not packet capture, DNS monitoring, payload inspection or complete network-flow telemetry.
- File integrity: metadata and hashes for explicitly selected paths. It does not upload file contents. Incomplete scans suppress deletion inference.
- Platform: Linux only. No Windows/macOS agent, kernel/eBPF telemetry, kernel audit stream, tamper-resistant self-protection, remote configuration management or vulnerability management.

## Event identity, idempotency and the local journal

- **Event ID:** `sha256("satark.native-event.v2" | source | cursor | record digest)`. The cursor is `device:inode:generation:offset` for authentication lines (generation increments on rotation or truncation/rewrite, detected by inode change or a fingerprint of the already-consumed file head) and the kernel boot ID for process and network observations; file-integrity events carry the path in the source and the content digest in the record. Two identical log lines at different offsets are different events; coverage-gap notices get their own cursor.
- **Sensor binding:** the authenticated sensor ID is bound server-side. The `firstlight_native_events` table has a unique `(sensor_id, event_id)` constraint, and stored evidence includes the sensor ID, so the same raw line from two endpoints, or the same ID in two tenants, never collides. The database decides duplicates, including for simultaneous uploads. The same ID with different content is rejected with HTTP 409.
- **Object store consistency:** an object written for a transaction that loses a race or rolls back is deleted. Objects whose commit outcome was ambiguous are kept. `python scripts/reconcile_evidence_objects.py [--delete-orphans]` reports unreferenced objects older than a grace period and referenced-but-missing objects (filesystem and S3 backends; S3 objects are matched by key under the configured bucket and prefix, and only evidence-shaped orphans older than the grace period are removed).
- **Bounded spool:** the journal is capped at 64 MiB; when full, collection fails without dropping or advancing past unacknowledged events. After a successful upload the agent compacts acknowledged records once the journal exceeds 4 MiB, keeping the chain verifiable through an anchor record. The hash chain detects accidental corruption and casual edits; it is not tamper-proof against an attacker who controls the endpoint.

## Response scope and safety

The only supported native response action is a five-minute nftables block for a globally routable IPv4/IPv6 address. Account disabling, process termination, host isolation and arbitrary command execution are not supported.

Response is disabled by default. To make the action available, an administrator must explicitly set `SATARK_ENABLE_LIVE_RESPONSE=true`, configure `FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS` on the API, and provision the root-owned endpoint exclusions file. The API and endpoint independently reject protected or non-global targets. The action also requires a different requester, approver and executor, exact confirmation, signed delivery and a separate human verifier.

A sensor acknowledgement is not proof that the firewall rule is active. The verifier must inspect endpoint state independently. If a command is delivered but the endpoint does not acknowledge it, the agent records an unknown result and never automatically executes it again.

The helper only supports `block-ip` (fixed five-minute expiry) and a read-only `verify-block`. It refuses to modify an existing `satark_firstlight` table, chain or set whose definition is unexpected and never touches other tables. The block is an inbound source-address drop; it does not terminate existing connections, stop outbound traffic or contain a compromised host.

The response approval/audit ledger currently uses a local SQLite database. A single durable API host and protected persistent volume are required; this design is not horizontally replicated or HA. Back up the ledger and validate its audit chain. Do not run multiple API replicas against separate local ledger files and assume they share approvals or command state.

## What is not collected

Kernel-level or eBPF events, process command lines and environment, packet payloads, complete network-flow history, DNS history, all filesystem activity, vulnerability inventory and most persistence mechanisms (cron, systemd units, SSH keys, kernel modules) are not collected.

## Acceptance requirements

CI tests cover event identity, database idempotency under concurrent uploads (PostgreSQL, non-superuser runtime role), journal bounds and compaction, helper schema and peer checks, unit-file privilege settings, nftables behaviour in a throwaway network namespace, protocol schema, signatures, timestamp checks, journal integrity, bounded collection, enrollment, nonce replay protection, approval lifecycle and endpoint-side protected-network policy. They do not prove live endpoint operation.

Before a production trial, use a disposable Linux endpoint and non-production tenant/case to verify:

1. Enrollment, one-time key delivery, key rotation, revocation and stable encryption-key recovery.
2. Authentication-log rotation/truncation, process/socket/FIM events, bounded resource use and reboot recovery.
3. Signed upload, duplicate delivery, nonce replay rejection, interrupted uploads and checkpoint recovery.
4. Cross-tenant rejection and case membership changes.
5. Endpoint-side protected-network file ownership/mode checks, protected IPv4/IPv6 rejection, nftables rule installation, automatic five-minute expiry and manual recovery.
6. Lost-command-acknowledgement behavior, at-most-once execution and independent endpoint verification.

Record the exact commit SHA, OS/kernel, sensor ID (never the key), timestamps, event/evidence IDs, command receipt and reviewer sign-off. Keep File Guard acceptance separate: FIRSTLIGHT tests do not certify Android scanning, and Android tests do not certify FIRSTLIGHT.