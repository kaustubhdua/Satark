# FIRSTLIGHT native Linux sensor

FIRSTLIGHT now uses a SATARK-owned Linux sensor, enrollment registry, signed ingestion API and narrowly scoped response agent. The endpoint path is independently implemented and has no external endpoint-platform runtime dependency.

**Product boundary:** FIRSTLIGHT is an evidence-first investigation workspace with limited Linux telemetry. It is not a full EDR/SIEM replacement and must not be marketed as kernel-level monitoring or universal endpoint visibility.

## Architecture

1. **Collection:** `satark_native_sensor.py` reads a configured Linux authentication log, captures bounded `/proc` process snapshots, records active TCP/UDP socket metadata from `/proc/net`, and scans explicitly selected file paths. File-integrity collection stores metadata and SHA-256 hashes, not file contents.
2. **Local journal:** observations are appended to a private JSONL journal with a SHA-256 hash chain. The journal buffers events while offline.
3. **Enrollment and keys:** an authenticated workspace owner or analyst enrolls a sensor against one tenant and case. FIRSTLIGHT generates a UUID and a random 256-bit key, returns the key once, and stores only a Fernet-encrypted key plus its fingerprint. `FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS` is a comma-separated Fernet keyring shared by all API replicas: active key first, previous keys retained for decryption. The legacy singular `FIRSTLIGHT_SENSOR_ENCRYPTION_KEY` remains supported for single-key deployments.
4. **Authentication:** `firstlight_native_agent.py` signs exact request bytes with HMAC-SHA256, a timestamp and a random nonce. The API rejects HTTP, redirects, stale timestamps, reused nonces, malformed batches and oversized bodies.
5. **Authorization and persistence:** the API maps the sensor ID to its server-side tenant, case and actor. Clients cannot choose their persistence scope. Membership and case access are rechecked; source events are stored as private evidence objects and audited.
6. **Investigation:** FIRSTLIGHT's deterministic investigation engine evaluates persisted events. Sensor observations are evidence, not an automatic verdict.
7. **Response:** a separately approved operator may queue one fixed five-minute nftables IP block for a specific enrolled Linux sensor. The endpoint validates the signed command, records an at-most-once receipt, checks its own root-owned protected-network exclusion file, and invokes a fixed helper. No arbitrary command or shell text is accepted.

## Enroll a sensor

Set `FIRSTLIGHT_SENSOR_ENCRYPTION_KEYS` on every API instance. Generate each Fernet key with:

```bash
python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
```

Keep every active and retained key in a secret manager and preserve the keyring separately from database backups. Losing all keys capable of decrypting stored sensor credentials makes enrolled sensors unusable. During rotation, put the new active key first and the previous key(s) after it, run `python scripts/rotate_firstlight_sensor_keys.py` to review a dry-run, then rerun with `--apply`. Keep old keys until rotation is verified and a protected backup of the new keyring exists. Only then may retired keys be removed.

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

The installer creates the unprivileged `satark-sensor` account, private state directory, systemd collection/upload/response units, a Python virtual environment, a root-owned response helper and a response-only systemd capability grant (`CAP_NET_ADMIN`). The collector and uploader remain unprivileged; the response service is also unprivileged and receives only the capability needed for nftables.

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

Enable `satark-firstlight-response.timer` only after the disposable endpoint response acceptance run passes. It polls every 30 seconds.

## Collection scope and limitations

- Authentication: incremental reads from one explicitly configured auth log. Some distributions use `/var/log/secure` rather than `/var/log/auth.log`.
- Processes: periodic `/proc` snapshots containing PID, PPID, process name, executable path, UID and start ticks. Short-lived processes between polls can be missed. Command-line arguments and environment variables are deliberately not collected.
- Network: active TCP/UDP socket metadata from `/proc/net`, not packet capture, DNS monitoring, payload inspection or complete network-flow telemetry.
- File integrity: metadata and hashes for explicitly selected paths. It does not upload file contents. Incomplete scans suppress deletion inference.
- Platform: Linux only. No Windows/macOS agent, kernel/eBPF telemetry, kernel audit stream, tamper-resistant self-protection, remote configuration management or vulnerability management.

## Response scope and safety

The only supported native response action is a five-minute nftables block for a globally routable IPv4/IPv6 address. Account disabling, process termination, host isolation and arbitrary command execution are not supported.

Response is disabled by default. To make the action available, an administrator must explicitly set `SATARK_ENABLE_LIVE_RESPONSE=true`, configure `FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS` on the API, and provision the root-owned endpoint exclusions file. The API and endpoint independently reject protected or non-global targets. The action also requires a different requester, approver and executor, exact confirmation, signed delivery and a separate human verifier.

A sensor acknowledgement is not proof that the firewall rule is active. The verifier must inspect endpoint state independently. If a command is delivered but the endpoint does not acknowledge it, the agent records an unknown result and never automatically executes it again.

The response approval/audit ledger currently uses a local SQLite database. A single durable API host and protected persistent volume are required; this design is not horizontally replicated or HA. Back up the ledger and validate its audit chain. Do not run multiple API replicas against separate local ledger files and assume they share approvals or command state.

## Acceptance requirements

CI tests cover protocol schema, signatures, timestamp checks, journal integrity, bounded collection, enrollment, nonce replay protection, approval lifecycle and endpoint-side protected-network policy. They do not prove live endpoint operation.

Before a production trial, use a disposable Linux endpoint and non-production tenant/case to verify:

1. Enrollment, one-time key delivery, key rotation, revocation and stable encryption-key recovery.
2. Authentication-log rotation/truncation, process/socket/FIM events, bounded resource use and reboot recovery.
3. Signed upload, duplicate delivery, nonce replay rejection, interrupted uploads and checkpoint recovery.
4. Cross-tenant rejection and case membership changes.
5. Endpoint-side protected-network file ownership/mode checks, protected IPv4/IPv6 rejection, nftables rule installation, automatic five-minute expiry and manual recovery.
6. Lost-command-acknowledgement behavior, at-most-once execution and independent endpoint verification.

Record the exact commit SHA, OS/kernel, sensor ID (never the key), timestamps, event/evidence IDs, command receipt and reviewer sign-off. Keep File Guard acceptance separate: FIRSTLIGHT tests do not certify Android scanning, and Android tests do not certify FIRSTLIGHT.