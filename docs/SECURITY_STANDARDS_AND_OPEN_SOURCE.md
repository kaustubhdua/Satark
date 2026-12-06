# Security standards and open-source reference plan

This document records authoritative references that should guide SATARK and FIRSTLIGHT implementation. It is a verification plan, not a claim of certification or complete standards compliance.

## MITRE ATT&CK® Enterprise

**Current integration:** FIRSTLIGHT now carries local context for the nine technique IDs referenced by its Python rules. The selected v20.1 snapshot is pinned in `data/firstlight/attack-techniques.json`, with a browser copy checked for parity.

- Source data: [attack-stix-data v20.1](https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1)
- [Terms of Use](https://attack.mitre.org/resources/terms-of-use/)
- [Legal and branding guidance](https://attack.mitre.org/resources/legal-and-branding/)

Keep the source release and copyright notice with redistributed data. Use “MITRE ATT&CK®” on first reference, and never imply MITRE endorsement. A technique mapping is context for triage, not proof of compromise, actor attribution or complete coverage. The committed subset is not the full ATT&CK knowledge base and is not a live feed.

## Sigma detection rules

**Recommended next integration:** add a versioned Sigma import/validation path for portable SIEM detections rather than copying large rule packs directly into FIRSTLIGHT.

- [Sigma rule specification 2.1.0](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md)
- [Sigma rule metadata guidance](https://sigmahq.io/docs/basics/rules)

Preserve, validate and display rule metadata: title, UUID, status, description, license, author, dates, references, log source, detection, false positives, level and tags. Validate rules against the official JSON schema and test conversions against the exact Wazuh/OpenSearch target. Treat new or unverified rules as experimental until false-positive and performance tests pass. Check the license of each rule or the governing repository before redistribution; the presence of a Sigma format does not grant rights to a third-party rule.

## YARA

**Existing integration:** SATARK File Guard includes optional YARA support and local signature rules. Expand it only with provenance, compilation and regression tests.

- [YARA 4.4 documentation](https://yara.readthedocs.io/en/stable/)
- [Writing YARA rules](https://yara.readthedocs.io/en/stable/writingrules.html)
- [VirusTotal YARA source](https://github.com/VirusTotal/yara)

Every imported rule should carry author, source permalink, license/terms, rule version, date, target file types and known false positives. Compile the complete rule set in CI using the pinned YARA version. Add harmless positive and negative fixtures; do not commit malware binaries or active malicious URLs. A YARA match is a signal, not a verdict.

## OWASP web and API verification

Use [OWASP ASVS 5.0.0](https://asvs.owasp.org/) as the versioned requirements catalogue for the web application, API, authentication, sessions, authorization, evidence storage, logging and deployment controls. Record the exact ASVS requirement IDs, test procedure, evidence, result and any exception. Automated DAST/SAST scans cover only part of the standard.

OWASP does not certify vendors or software as ASVS-compliant. Do not advertise “OWASP certified” or claim full ASVS compliance based only on CI.

## OWASP Android verification

Use the [OWASP MASVS](https://mas.owasp.org/MASVS/) and [Mobile Application Security Testing Guide](https://mas.owasp.org/MASTG/) for the Android client. Verify local data storage, cryptography, platform permissions, Android intents/share receivers, backup behavior, network boundaries, exported components, WebView usage and resilience. Keep server/API requirements under ASVS; MASVS focuses on the mobile client.

A meaningful review needs the APK, source, build configuration, test account where applicable, emulator/device evidence and a documented test scope. Emulator smoke tests do not replace physical-device testing or an open-book security review.

## SATARK implementation rules

1. Keep raw data, derived features, trained weights, test fixtures and reference metadata in separate, clearly named locations.
2. Store source URL, exact release/commit, retrieval date, license/terms, attribution, label meaning, row count, deduplication method and SHA-256 for every imported dataset.
3. Never commit a dataset or rule pack whose redistribution rights are unclear. Use reproducible download scripts and ignored local caches for large or restricted corpora.
4. Do not use test fixtures as model-training data or report synthetic-fixture results as real-world model metrics.
5. Keep train/validation/test partitions source-, campaign-, sender- or time-disjoint wherever the dataset supports it. Report class balance, precision, recall, false-positive rate, calibration and confidence intervals.
6. Treat model scores, Sigma matches, YARA matches and ATT&CK mappings as advisory signals. Preserve provenance and evidence; do not trigger containment automatically.
7. Record external dependencies honestly: real Wazuh, SMTP/SES, S3, production PostgreSQL, off-host backups and physical Android tests require owner-controlled infrastructure and evidence.

## Current gaps

- Sigma ingestion and conversion to the configured Wazuh/OpenSearch schema are not implemented by this reference document.
- The nine-entry ATT&CK subset must grow only when reviewed FIRSTLIGHT rules need additional mappings.
- ASVS/MASVS requirement-by-requirement verification has not been completed.
- Community YARA/Sigma rules require per-rule licensing review, provenance, false-positive testing and performance checks before inclusion.
- Real-provider integration, production recovery and physical-device testing remain separate acceptance gates.
