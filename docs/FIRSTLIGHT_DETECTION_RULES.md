# FIRSTLIGHT deterministic detection rule registry

**Registry version:** 1.1.0  
**Author:** SATARK maintainers  
**Review date:** 2026-12-03

FIRSTLIGHT adds stable rule identifiers and version metadata to deterministic findings. These rules are bounded triage heuristics, not a replacement for source-native detections and not proof of compromise. ATT&CK mappings below are candidate investigative context only; they do not establish that a technique occurred.

Severity is an analyst triage priority, **not** confidence, probability, or proof of compromise. A high-severity heuristic still requires corroboration. (Historical: a Wazuh-indexer rule FL-WAZUH-001 was removed with the Wazuh runtime; its identifier is retired and not reused. `info`; the upstream Wazuh level is retained separately as `source_rule_level` and mapped to `source_severity` (`medium`, `high`, or `critical`). This prevents vendor severity from being misrepresented as an independently calibrated SATARK conclusion.

| Rule ID | Finding | Severity | Logic type | Candidate ATT&CK mapping | False-positive context | Key limitation |
|---|---|---|---|---|---|---|
| FL-IDENTITY-001 | Unfamiliar successful login | Medium | Single-event heuristic | T1078 — Valid Accounts | Travel, new devices, VPNs, incomplete baselines | Novel context is not proof of account compromise |
| FL-MAIL-001 | Mailbox forwarding or rule change | High | Single-event heuristic | T1114.003 — Email Forwarding Rule | Approved delegation, migrations, user forwarding | Authorization and destination require independent review |
| FL-IDENTITY-002 | Authentication setting changed | Medium | Single-event heuristic | T1098 — Account Manipulation | User security updates and approved administration | Does not establish whether the change was unauthorized |
| FL-PHISH-001 | Social-engineering indicators | Medium | Keyword heuristic | T1566 — Phishing | Awareness examples and quoted messages | Wording alone does not establish phishing or interaction |
| FL-ENDPOINT-001 | Potentially suspicious endpoint activity | Medium | Keyword heuristic | T1204.002 — Malicious File | Admin scripts, installers, developer tools | Underlying file/process is not inspected by this rule |
| FL-ENDPOINT-002 | Unusual process ancestry | High | Process relationship heuristic | T1059 — Command and Scripting Interpreter | Updaters, shell wrappers, management agents | Requires endpoint corroboration; unusual ancestry can be legitimate |
| FL-NETWORK-001 | Potentially suspicious network activity | Medium | Network indicator heuristic | None asserted | Shared hosting, CDNs, scanners, new services | Destination reputation is not independently checked |
| FL-DISCOVERY-001 | Possible data staging | High | File-path heuristic | T1074 — Data Staged | Backups, packaging, build artifacts | Paths and archive names do not prove staging or exfiltration |
| FL-IDENTITY-003 | Follow-on identity session | Info | Temporal correlation | T1078 — Valid Accounts | Normal sessions and token refreshes | A session following authentication is expected in normal activity |
| FL-GENERIC-000 | No rule matched — analyst review required | Info | No rule match | None asserted | No-match is not a false-positive determination | No match is not a safety clearance |

## Metadata contract

Every mapped finding exposes:

- Stable rule ID and semantic rule version.
- Rule source, author, and ISO-8601 review date.
- Human-readable description, severity, and logic type.
- Candidate ATT&CK techniques, if any.
- Rule limitations and false-positive notes.
- Test fixture references identifying the rule-registry contract tests.

Unmapped findings use FL-UNMAPPED-000, have no ATT&CK mapping, and explicitly disclose that no versioned metadata or precision claim is available. The registry returns defensive copies so a caller cannot mutate shared rule definitions.

## Change control

- Rule IDs are stable identifiers; increment the registry version when rule semantics or mappings change.
- Update the review date when the registry receives a substantive review; do not treat the date as independent certification.
- Every rule change should include positive and negative fixtures, schema validation, boundary tests, and a regression run against representative recorded events.
- ATT&CK mappings should be reviewed against the current MITRE ATT&CK knowledge base before release.
- Do not describe a rule as validated against live telemetry until source mapping and false-positive/false-negative behavior have been measured on an authorized test environment.
- Do not claim precision or recall from synthetic fixtures or rule metadata alone.
