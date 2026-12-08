# FIRSTLIGHT threat model

Scope: the hosted FIRSTLIGHT platform and the native Linux sensor. File Guard (Android, offline) has its own privacy model in [ARCHITECTURE.md](ARCHITECTURE.md) and is not covered here.

## Assets

Tenant case data and evidence; sensor HMAC keys; operator sessions and MFA secrets; the response channel (it can change a host firewall); evidence-store integrity.

## Trust boundaries and threats

| # | Boundary | Threat | Mitigation in this branch | Verified by | Residual risk |
|---|---|---|---|---|---|
| 1 | Endpoint to API | Forged or replayed upload | HMAC-SHA256 over timestamp, nonce and body; persistent nonce table; clock-skew window | `tests/test_firstlight_native_api.py` | A compromised endpoint holding its key can upload anything for its own sensor. |
| 2 | Endpoint to API | Sensor claims another tenant, case or sensor ID | Server binds tenant, case, actor and sensor ID from the enrolled record; client values ignored | native API tests | None known. |
| 3 | API to DB | Cross-tenant read or write | Forced RLS on tenant tables, non-superuser `satark_runtime`, SECURITY DEFINER membership helper | PostgreSQL suite incl. concurrent test run as `satark_runtime` | Superuser or `satark_backup` misuse is an operator control. |
| 4 | Ingest | Duplicate or conflicting events | Unique `(sensor_id, event_id)`; same ID with different content returns 409; loser's object discarded | `tests/test_firstlight_native_idempotency.py` (PostgreSQL concurrent test) | S3 object reconciliation is not implemented. |
| 5 | Ingest | DB and object store diverge | Object written first, discarded on failure; `scripts/reconcile_evidence_objects.py` reports orphans, stale parts, missing objects (filesystem only) | idempotency tests | Needs scheduling by the operator. |
| 6 | Endpoint | Disk exhaustion by journal | 64 MiB cap, append fails loudly, anchored compaction after acknowledged upload | `tests/test_native_journal_spool.py` | Sensor stops recording when full; gap is visible, not silent. |
| 7 | Endpoint | Journal tampering | Hash chain detects edits and truncation inside the chain | journal tests | Not tamper-proof against root on the endpoint. |
| 8 | Response | Agent compromise becomes root | Agent has no capabilities; helper is root with only `CAP_NET_ADMIN`, uid-checked socket, fixed schema, validated address, protected-network list, fixed TTL | `tests/test_native_response_units.py`, `tests/test_native_response_nft_live.py` | Not run under systemd on a real host (BLOCKED). |
| 9 | Response | Block the operator's own access or critical hosts | Protected networks file, validated before apply | unit tests | Operator must populate the file. |
| 10 | Response | Pre-existing nft state tampered | Helper refuses to modify unexpected `satark_firstlight` objects | namespace nft tests | None known. |
| 11 | Response | Self-approval | Requester, approver and executor must differ; commands are signed, expiring, sensor-bound | existing response tests | Single SQLite ledger means one API host. |
| 12 | Response | Silent failure or retry storm | Read-back verification; unconfirmed result is "unknown", never retried automatically | unit tests | Needs manual operator follow-up. |
| 13 | Supply chain | Third-party EDR runtime dependency | `scripts/check_no_wazuh_runtime.py` in CI | `tests/test_check_no_wazuh_runtime.py` | Dependency and licence audit not completed (see audit). |
| 14 | Browser | CSRF, session theft | Origin checks, secure cookies, MFA | existing API tests | Browser smoke and axe not run here. |

## Out of scope / not claimed

Kernel-level evasion by a root attacker, forensic-grade evidence, formal detection accuracy (no labelled corpus has been measured), multi-host response ledger.
