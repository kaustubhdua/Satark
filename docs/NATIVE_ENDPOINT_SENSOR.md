# FIRSTLIGHT Native Sensor — first-party telemetry path

FIRSTLIGHT now has an independently authored native sensor protocol and ingestion API. This path does not embed, link, or copy Wazuh code. It uses standard Python libraries, HTTPS, per-sensor HMAC authentication, the existing SATARK private evidence store, tenant membership checks, and the FIRSTLIGHT investigation engine.

This is an initial Linux-focused telemetry path, not a feature-equivalent replacement for a full EDR/SIEM. Do not market it as kernel-level monitoring, universal endpoint visibility, or automated response.

## Architecture

1. **Collection:** `satark_native_sensor.py` reads explicitly selected Linux authentication logs, snapshots bounded `/proc` process metadata, records active outbound TCP/UDP socket metadata from `/proc/net`, and scans explicitly selected file paths. File-integrity collection records metadata and SHA-256 hashes; it does not upload file contents. Process snapshots do not read command lines.
2. **Local journal:** events are written to a private JSONL journal with a SHA-256 hash chain. The journal is the offline buffer.
3. **Authentication:** `firstlight_native_agent.py` signs each exact canonical JSON batch with an individual per-sensor HMAC-SHA256 key. The request includes a timestamp and random nonce and is sent only over HTTPS.
4. **Server authorization:** the API resolves the sensor ID through the private `FIRSTLIGHT_NATIVE_SENSOR_KEYS` registry. The sensor cannot choose its tenant, case, or actor in the request body.
5. **Persistence:** the API validates event schema, timestamps, size and HMAC, checks the configured actor's workspace membership and case, stores each canonical event as a private evidence object, deduplicates by SHA-256, and appends a tenant audit event.
6. **Investigation:** the existing FIRSTLIGHT case investigation worker analyzes persisted events using deterministic rules. Sensor events are evidence, not a verdict.

## Local collection

Use Python 3.12+ on an authorized Linux endpoint. Choose paths appropriate to the distribution and the monitoring policy.

```bash
python satark_native_sensor.py auth-log --path /var/log/auth.log --journal ./state/native-events.jsonl
python satark_native_sensor.py file-scan --paths /etc/ssh /etc/sudoers.d --state ./state/file-manifest.json --journal ./state/native-events.jsonl
python satark_native_sensor.py verify-journal --journal ./state/native-events.jsonl
python -m unittest -v tests.test_satark_native_sensor
```

Some distributions use `/var/log/secure`. The collector skips symlinks and non-regular files, caps log input at 2 MiB, caps individual file reads at 16 MiB, and limits a scan to 5,000 files. Run with least privilege and only against paths the operator is authorized to inspect.

## Enroll a sensor

FIRSTLIGHT now stores sensor identities in its tenant-scoped database registry. Sensor secrets are encrypted at rest using a dedicated Fernet key. Configure `FIRSTLIGHT_SENSOR_ENCRYPTION_KEY` on every API replica with the same value; generate it once using:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Store it in your deployment secret manager. Losing or changing this key makes existing encrypted sensor credentials unreadable. Restore the original key before rotating sensors. Never commit it.

An authenticated workspace owner or analyst enrolls a sensor against a case:

```bash
curl --fail-with-body --request POST \
  --header "Authorization: Bearer $SATARK_SESSION_TOKEN" \
  --header "Content-Type: application/json" \
  --data '{"tenant_id":"TENANT_UUID","case_id":"CASE_UUID","name":"Linux production host 01"}' \
  https://YOUR_FIRSTLIGHT_HOST/api/firstlight/native-sensors/enrollments
```

The response contains a UUID sensor ID and a 256-bit hex key exactly once. Store both in the endpoint's protected secret directory; do not put the key in command-line arguments, shell history, logs, tickets or source control. The key is not retrievable from FIRSTLIGHT after enrollment. The API stores only an encrypted copy and a SHA-256 fingerprint.

List enrolled sensors with `GET /api/firstlight/native-sensors/enrollments?tenant_id=TENANT_UUID`. Rotate a key with `POST /api/firstlight/native-sensors/enrollments/SENSOR_UUID/rotate`; the returned key is shown once and the previous key becomes invalid immediately. Revoke a sensor with `POST /api/firstlight/native-sensors/enrollments/SENSOR_UUID/revoke`. These actions are workspace-authenticated and audited. Sensor identities, nonces and events are tenant-scoped by PostgreSQL row-level security.

## Automated Linux deployment

The repository includes a systemd-based deployment for scheduled collection and upload. On a supported Linux host, copy/clone the repository to the endpoint and run the installer as root:

```bash
sudo scripts/install_firstlight_native_sensor.sh "$PWD"
```

The installer creates a dedicated unprivileged `satark-sensor` account, private state directory, Python virtual environment, and hardened systemd units. It does not enroll the endpoint or install credentials. Configure:

- `/etc/satark-firstlight/agent.env`: HTTPS API URL and the UUID returned by enrollment
- `/etc/satark-firstlight/sensor.key`: the one-time 64-character hex key, owned by root and mode `0600`

The uploader service reads the key using systemd's credential mechanism. Enable the timers after configuration:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now satark-firstlight-collect.timer satark-firstlight-upload.timer
systemctl list-timers 'satark-firstlight-*'
journalctl -u satark-firstlight-collect.service -u satark-firstlight-upload.service
```

The collection timer runs every 60 seconds; the uploader independently retries every 60 seconds. The collector uses an incremental auth-log cursor and handles inode changes/truncation. If it falls more than the bounded 2 MiB backlog behind, it emits a `sensor_health` coverage-gap event. Edit the collection unit's auth-log path for distributions that use `/var/log/secure`. The unit's `SupplementaryGroups=adm` may need to be changed to the local log-reader group (commonly `systemd-journal` or `adm`).

Do not run both manual collection and the timer against the same state/journal directory concurrently. The local journal is a single-writer append log; a future multi-process collector lock is required before parallel collectors are supported.

## Upload and durable checkpoint

The endpoint URL must be the HTTPS API route:

```text
https://YOUR_FIRSTLIGHT_HOST/api/firstlight/native-sensors/events
```

Upload the journal:

```bash
python firstlight_native_agent.py upload \
  --url https://YOUR_FIRSTLIGHT_HOST/api/firstlight/native-sensors/events \
  --agent-id linux-prod-01 \
  --key-file ./secrets/sensor.key \
  --journal ./state/native-events.jsonl \
  --checkpoint ./state/firstlight-upload.json
```

The uploader verifies the local hash chain, submits at most 500 events per request, and advances its local upload checkpoint only after a matching HTTP 202 acknowledgement. Re-running safely resubmits only events after the last acknowledged chain hash. Keep the journal and checkpoint on protected persistent storage and include both in the endpoint backup policy.

The server response reports received, persisted and duplicate counts. A duplicate event is not inserted twice into the same case. A successful HTTP response confirms API persistence, not that the endpoint is uncompromised or that every relevant event was collected.

## Security and evidence boundaries

- HTTPS certificate validation is mandatory. Redirects are rejected.
- Each sensor has an individual 256-bit-or-stronger HMAC key. The signature covers the exact request body, timestamp and nonce. Requests outside the five-minute clock-skew window are rejected.
- Sensor identity is mapped server-side to a single tenant/case/actor. Clients cannot set their own persistence scope.
- Batches are capped at 500 events and 512 KiB; individual event records are capped at 16 KiB.
- Event timestamps older than 30 days or more than five minutes in the future are rejected.
- Evidence objects are private and SHA-256 deduplicated. The workspace actor's membership is rechecked at ingest time.
- HMAC proves possession of the enrolled key, not endpoint integrity. A compromised host or stolen key can emit fabricated events.
- The local hash chain detects ordinary modification, but a privileged attacker who can rewrite the entire journal can recompute it. External anchoring is needed for stronger tamper evidence.
- Process telemetry is a periodic `/proc` snapshot. It can miss short-lived processes between scans and is not an audit stream. Process-exit events are emitted only when both the previous and current snapshots were complete; permission-limited or truncated scans suppress exit inference. It records PID, parent PID, process name, executable path, UID and start ticks; it deliberately does not collect command-line arguments or environment variables. Network collection records active TCP/UDP local and remote address/port, socket state and UID from `/proc/net`; it does not capture packets, DNS queries, payloads or complete network flows.\n- The current collector is pull-based and Linux-focused. It does not provide kernel audit/eBPF, Windows Sysmon, macOS Endpoint Security, complete process/network telemetry, remote configuration management, sensor self-protection, or automated response.
- No response action is triggered by telemetry or detection output. A separately approved operator workflow can queue one fixed temporary public-IP block to an enrolled Linux sensor; the endpoint agent never accepts arbitrary commands or shell text. The action is disabled by default, expires after five minutes, and requires distinct requester, approver and executor identities plus independent operator verification.

## Guarded native response (limited preview)

The first-party response path currently supports only one operation: temporarily block a globally routable IPv4 or IPv6 address on an enrolled Linux endpoint using a dedicated nftables table. The block expires automatically after five minutes. There is no arbitrary command execution, account disabling, process killing, host isolation, Windows response or macOS response.

Before enabling it, configure `FIRSTLIGHT_NATIVE_PROTECTED_NETWORKS` with every management, API, VPN and protected infrastructure CIDR. Keep `SATARK_ENABLE_LIVE_RESPONSE=false` until this configuration and the lab acceptance are complete. The API refuses targets inside those protected networks and refuses non-global addresses.

The installer adds a root-owned fixed helper and a sudoers rule allowing the unprivileged `satark-sensor` account to invoke only that helper. The helper accepts only `block-ip --address`, validates the address again, and uses fixed nftables operations with a hard-coded five-minute timeout. It does not invoke a shell or accept user-supplied nftables expressions.

Response workflow:
1. An analyst requests `native.block_ip` against an exact enrolled sensor and address.
2. A different workspace owner/responder approves it.
3. A third operator executes it with exact confirmation: `CONFIRM BLOCK_IP SENSOR_UUID IP_ADDRESS`.
4. The command is queued for that sensor and delivered once over the mutually authenticated signed channel.
5. The endpoint records an at-most-once receipt before running the fixed helper and returns a signed result.
6. A separate operator independently inspects endpoint firewall state and records verification. A sensor acknowledgement alone is not independent proof.

Enable the response timer only after the enrollment, HTTPS upload, sensor-key protection, nftables behavior and protected-network exclusions have been tested on a disposable Linux endpoint. The response poll timer runs every 30 seconds. A command delivered but not acknowledged is never automatically replayed; inspect endpoint state and reconcile the approval manually.

## Acceptance evidence

The CI suite covers protocol validation, signature tampering, key separation, timestamp expiry, malformed batches, local journal integrity, incremental authentication-log cursor behavior, process snapshots, and bounded file collection. These are software tests, not proof of real endpoint deployment.

A separate live acceptance run must use an authorized disposable Linux endpoint and a non-production FIRSTLIGHT case. Record the exact API commit, sensor version, OS/kernel, enrolled sensor ID (not its key), TLS verification, generated event types, persisted evidence IDs and digests, duplicate replay result, journal restart/retry behavior, cross-tenant rejection, and case investigation result. Redact all secrets and personal data.

## Current migration status

This native path is being introduced alongside the legacy Wazuh adapter so that the new path can be validated without breaking existing deployments. The Wazuh code, Wazuh-specific response executor and deployment profile are not removed in this change. Do not disable or delete them until native telemetry and response requirements have independent acceptance evidence. Native response is not implemented; customers must not be told otherwise.
