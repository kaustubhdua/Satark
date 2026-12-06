# FIRSTLIGHT threat-context data

This directory contains a compact, versioned reference dataset used by FIRSTLIGHT to enrich its deterministic finding metadata with MITRE ATT&CK technique names, tactic labels, short explanatory summaries and canonical links.

## Included data

- `attack-techniques.json` contains the nine ATT&CK Enterprise technique IDs currently referenced by the FIRSTLIGHT Python rule registry.
- The snapshot is pinned to ATT&CK Enterprise release **20.1**, published 2026-11-05.
- The summaries are short SATARK-authored explanations, not verbatim copies of MITRE descriptions.
- The data is loaded locally. FIRSTLIGHT does not contact MITRE or any threat-intelligence provider at runtime.

## Attribution and terms

Source: [MITRE ATT&CK STIX data](https://github.com/mitre-attack/attack-stix-data), release [v20.1](https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1).

MITRE's [Terms of Use](https://attack.mitre.org/resources/terms-of-use/) grant a non-exclusive, royalty-free license for research, development and commercial purposes, provided the copyright designation and license are reproduced with copies. Required notice:

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

MITRE also states that ATT&CK is not exhaustive and that coverage mappings do not guarantee complete defensive coverage.

## Interpretation rules

- An ATT&CK mapping is candidate investigation context, not proof that a technique occurred.
- A rule match is a triage heuristic; corroborate it against source telemetry and case evidence.
- Technique mappings do not represent observed threat prevalence, detection coverage, model accuracy or an indicator feed.
- Do not use this selected subset as a replacement for the full ATT&CK knowledge base.
- No live response action may be triggered by an ATT&CK mapping or model output.

## Updating the snapshot

1. Review the latest upstream release and terms.
2. Update the release, publication date, source links and copyright notice.
3. Add only technique IDs used by reviewed FIRSTLIGHT rules.
4. Keep descriptions concise and evidence-first; avoid implying that the technique was observed.
5. Run `python -m unittest tests.test_firstlight_attack_catalog tests.test_firstlight_rules`.
6. Review the mapping and false-positive notes with a security analyst before release.
