# FIRSTLIGHT MITRE ATT&CK® context integration

## Purpose

FIRSTLIGHT findings now include a local, versioned context object for each MITRE ATT&CK® technique referenced by a registered deterministic rule. The context contains the technique ID, name, tactic labels, a short explanation and a canonical MITRE ATT&CK URL.

## Runtime behavior

- The selected snapshot is stored in `data/firstlight/attack-techniques.json`.
- `firstlight_attack_catalog.py` loads it locally; no network request or external provider credential is required.
- `firstlight_rules.rule_metadata()` adds an `attack_context` array alongside the existing `attack_techniques` IDs.
- `firstlight_engine.py` already attaches rule metadata to findings, so Python-side FIRSTLIGHT findings carry the richer context.
- Registry validation fails if a rule references an ID missing from the committed catalog.

## Safety and interpretation

ATT&CK mappings describe possible behavioral context. Use of MITRE ATT&CK® does not imply MITRE endorsement of SATARK. They do not prove an adversary action occurred, identify an actor, establish compromise, or authorize containment. Analysts must corroborate with sealed evidence, source telemetry, asset/identity context and an approved case workflow. Response remains separately guarded and disabled by default.

The snapshot contains only the nine technique IDs currently used by FIRSTLIGHT rules. It is not the full ATT&CK dataset and is not a live threat-intelligence feed.

See [data/firstlight/README.md](../data/firstlight/README.md) for provenance, attribution and update procedure.
