# FIRSTLIGHT Native Sensor — first-party telemetry path

FIRSTLIGHT now has an independently authored native sensor protocol and ingestion API. This path does not embed, link, or copy Wazuh code. It uses standard Python libraries, HTTPS, per-sensor HMAC authentication, the existing SATARK private evidence store, tenant membership checks, and the FIRSTLIGHT investigation engine.

This is an initial Linux-focused telemetry path, not a feature-equivalent replacement for a full EDR/SIEM. Do not market it as kernel-level monitoring, universal endpoint visibility, or automated response.

## Architecture

1. **Collection:** `satark_native_sensor.py` reads explicitly selected Linux authentication logs, snapshots bounded `/proc` process metadata, and scans explicitly selected file paths. File-integrity collection records metadata and SHA-256 hashes; it does not upload file contents. Process snapshots do not read command lines.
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

Generate an individual random key on a trusted operator workstation:

```bash
openssl rand -hex 32
```

Keep the key private and install it on the endpoint in a file readable only by the sensor service account (POSIX mode `0600`). Never commit it or pass it in a command-line argument.

On the FIRSTLIGHT API host, configure `FIRSTLIGHT_NATIVE_SENSOR_KEYS` as a private JSON object. Each key maps one sensor ID to exactly one tenant, case, actor, and hex-encoded key:

```json
{
  "linux-prod-01": {
    "key": "64_HEX_CHARACTERS_FROM_OPENSSL",
    "tenant_id": "TENANT_UUID",
    "case_id": "CASE_UUID",
    "actor_id": "USER_UUID"
  }
}
```

The configured actor must remain an active owner, responder, or analyst in the workspace, and the case must remain in that tenant. Provision one unique key per endpoint. Rotate by replacing the key through the private deployment secret process. Do not use one shared key across customer tenants.

Restart the API after changing the registry. The registry is intentionally an environment-backed first milestone; it is not yet a self-service enrollment UI or a dedicated sensor identity database. Restrict API access at the reverse proxy and apply per-sensor request rate limits there.

## Upload and durable checkpoint

The endpoint URL must be the HTTPS API route:

```text
https://YOUR_FIRSTLIGHT_HOST/api/firstlight/native-sensors/events
```

Upload the journal:

```bash
python firstlight_native_agent.py \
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
- Process telemetry is a periodic `/proc` snapshot. It can miss short-lived processes between scans and is not an audit stream. Process-exit events are emitted only when both the previous and current snapshots were complete; permission-limited or truncated scans suppress exit inference. It records PID, parent PID, process name, executable path, UID and start ticks; it deliberately does not collect command-line arguments or environment variables.\n- The current collector is pull-based and Linux-focused. It does not provide kernel audit/eBPF, Windows Sysmon, macOS Endpoint Security, complete process/network telemetry, remote configuration management, sensor self-protection, or automated response.
- No response action is triggered by sensor events. Findings are triage leads and require analyst validation.

## Acceptance evidence

The CI suite covers protocol validation, signature tampering, key separation, timestamp expiry, malformed batches, local journal integrity and bounded collection. These are software tests, not proof of real endpoint deployment.

A separate live acceptance run must use an authorized disposable Linux endpoint and a non-production FIRSTLIGHT case. Record the exact API commit, sensor version, OS/kernel, enrolled sensor ID (not its key), TLS verification, generated event types, persisted evidence IDs and digests, duplicate replay result, journal restart/retry behavior, cross-tenant rejection, and case investigation result. Redact all secrets and personal data.

## Current migration status

This native path is being introduced alongside the legacy Wazuh adapter so that the new path can be validated without breaking existing deployments. The Wazuh code, Wazuh-specific response executor and deployment profile are not removed in this change. Do not disable or delete them until native telemetry and response requirements have independent acceptance evidence. Native response is not implemented; customers must not be told otherwise.
